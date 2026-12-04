use std::{
   cell::{
      Cell,
      RefCell,
   },
   collections::HashMap,
};

use exports::sunbird::plugin::discord_write_handler;
use sunbird::plugin::{
   discord::{
      Interceptor,
      Method,
      Request,
      Response,
      Route,
   },
   discord_write::{
      intercept_requests,
      intercept_responses,
   },
   entities::Body,
   host::now,
   json::{
      Kind,
      Value as Json,
   },
};
use sunbird_sdk::Api;

const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const MAX_PART_LEN: usize = 64;
// Keep pending upload records for 24 hours so abandoned drafts expire without
// evicting active ones.
const PENDING_TTL_MS: u64 = 24 * 60 * 60 * 1_000;

#[derive(Clone, Copy, sunbird_sdk::Tag)]
enum Hook {
   Upload,
   Message,
   Edit,
   UploadResponse,
}

#[derive(Clone, Copy, sunbird_sdk::Choice)]
enum MethodKind {
   #[choice(value = "random", label = "Random characters")]
   Random,
   #[choice(value = "consistent", label = "Consistent name")]
   Consistent,
   #[choice(value = "timestamp", label = "Timestamp")]
   Timestamp,
}

#[derive(sunbird_sdk::Settings)]
struct Options {
   #[setting(
      key = "method",
      title = "Anonymising method",
      description = "How uploaded file names are generated",
      default = MethodKind::Random
   )]
   method:            MethodKind,
   #[setting(
      key = "randomisedLength",
      title = "Random characters length",
      description = "Length of the random name when using random characters (1 to 32)",
      default = 10.0
   )]
   randomised_length: f64,
   #[setting(
      key = "consistent",
      title = "Consistent name",
      description = "File name used when the consistent method is selected",
      default = "image"
   )]
   consistent:        String,
   #[setting(
      key = "prefix",
      title = "Prefix",
      description = "Optional prefix added before the generated name",
      default = "file-"
   )]
   prefix:            String,
}

struct PendingName {
   count:       usize,
   recorded_at: u64,
}

#[derive(Default)]
struct PendingUploads {
   /// Channel-scoped basenames reserved by `POST /attachments`, before the
   /// server returns the full cloud `upload_filename`.
   names:   HashMap<(Option<u64>, String), PendingName>,
   /// Exact cloud `upload_filename` paths returned by `POST /attachments`.
   uploads: HashMap<String, u64>,
}

impl PendingUploads {
   fn prune(&mut self, current_ms: u64) {
      self
         .names
         .retain(|_, entry| current_ms.saturating_sub(entry.recorded_at) <= PENDING_TTL_MS);
      self
         .uploads
         .retain(|_, recorded_at| current_ms.saturating_sub(*recorded_at) <= PENDING_TTL_MS);
   }

   fn record_name(&mut self, channel: Option<u64>, name: &str, current_ms: u64) {
      self.prune(current_ms);
      let key = (channel, name.to_ascii_lowercase());
      let entry = self.names.entry(key).or_insert(PendingName {
         count:       0,
         recorded_at: current_ms,
      });
      entry.count = entry.count.saturating_add(1);
      entry.recorded_at = current_ms;
   }

   fn promote_upload(&mut self, channel: Option<u64>, upload_filename: &str, current_ms: u64) {
      let Some(basename) = upload_filename.rsplit('/').next() else {
         return;
      };
      if self.take_name(channel, basename) {
         self.prune(current_ms);
         self.uploads.insert(upload_filename.to_owned(), current_ms);
      }
   }

   fn take_name(&mut self, channel: Option<u64>, basename: &str) -> bool {
      let key = (channel, basename.to_ascii_lowercase());
      let Some(entry) = self.names.get_mut(&key) else {
         return false;
      };
      entry.count = entry.count.saturating_sub(1);
      if entry.count == 0 {
         self.names.remove(&key);
      }
      true
   }

   fn take_upload(&mut self, channel: Option<u64>, upload_filename: &str, basename: &str) -> bool {
      if self.uploads.remove(upload_filename).is_some() {
         return true;
      }
      self.take_name(channel, basename)
   }
}

thread_local! {
   static SEED: Cell<u64> = const { Cell::new(0) };
   static LAST_TIMESTAMP: Cell<u64> = const { Cell::new(0) };
   static HOOKS: RefCell<Vec<Interceptor>> = const { RefCell::new(Vec::new()) };
   static PENDING: RefCell<PendingUploads> = RefCell::new(PendingUploads::default());
}

struct Rng {
   state: u64,
}

impl Rng {
   fn new() -> Self {
      let state = SEED.with(|seed| {
         let existing = seed.get();
         if existing != 0 {
            return existing;
         }
         // Mix the initial clock value with SplitMix64 so the first output is
         // well-distributed.
         let mut z = now().wrapping_add(0x9E37_79B9_7F4A_7C15);
         z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
         z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
         let mixed = (z ^ (z >> 31)) | 1;
         seed.set(mixed);
         mixed
      });
      Self { state }
   }

   fn next(&mut self) -> u64 {
      let mut x = self.state;
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      self.state = x;
      SEED.with(|seed| seed.set(x));
      x
   }
}

fn next_timestamp() -> u64 {
   LAST_TIMESTAMP.with(|last| {
      let next = now().max(last.get().saturating_add(1));
      last.set(next);
      next
   })
}

const fn random_length(raw: f64) -> usize {
   if !raw.is_finite() {
      return 10;
   }
   #[expect(
      clippy::cast_possible_truncation,
      clippy::cast_sign_loss,
      reason = "clamped to 1..=32 first"
   )]
   let len = raw.round().clamp(1.0, 32.0) as usize;
   len
}

fn random_chars(len: usize, rng: &mut Rng) -> String {
   let mut out = String::with_capacity(len);
   for _ in 0..len {
      let idx = usize::try_from(rng.next() % 36).unwrap_or(0);
      out.push(ALPHABET[idx] as char);
   }
   out
}

// Discord keeps ASCII alphanumerics, `-` and `_` verbatim in cloud upload keys.
fn sanitize_part(raw: &str) -> String {
   raw.chars()
      .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
      .take(MAX_PART_LEN)
      .collect()
}

/// The `.ext` or `.tar.ext` ending of `filename`, at most 16 alphanumerics.
fn extension(filename: &str) -> Option<&str> {
   let dot = filename.rfind('.')?;
   let tail = &filename[dot + 1..];
   if tail.is_empty() || tail.len() > 16 || !tail.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
      return None;
   }
   let start = if dot >= 4 && filename.as_bytes()[dot - 4..dot].eq_ignore_ascii_case(b".tar") {
      dot - 4
   } else {
      dot
   };
   Some(&filename[start..])
}

fn anonymise(filename: &str, options: &Options, rng: &mut Rng) -> String {
   let suffix = extension(filename)
      .filter(|suffix| !filename.starts_with(suffix))
      .unwrap_or("");
   let prefix = sanitize_part(&options.prefix);
   match options.method {
      MethodKind::Random => {
         let len = random_length(options.randomised_length);
         let random = random_chars(len, rng);
         format!("{prefix}{random}{suffix}")
      },
      MethodKind::Consistent => {
         let consistent = sanitize_part(&options.consistent);
         let base = if consistent.is_empty() {
            "image"
         } else {
            consistent.as_str()
         };
         format!("{prefix}{base}{suffix}")
      },
      MethodKind::Timestamp => format!("{prefix}{}{suffix}", next_timestamp()),
   }
}

fn alias_pattern(name: &str) -> bool {
   let lower = name.to_ascii_lowercase();
   let Some(rest) = lower.strip_prefix("file-") else {
      return false;
   };
   let Some((id, ext)) = rest.split_once('.') else {
      return rest.len() == 10 && rest.chars().all(|c| c.is_ascii_alphanumeric());
   };
   if id.len() != 10 || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
      return false;
   }
   let ext_lower = ext.strip_prefix("tar.").unwrap_or(ext);
   !ext_lower.is_empty()
      && ext_lower.len() <= 16
      && ext_lower.chars().all(|c| c.is_ascii_alphanumeric())
}

fn anonymise_attachments(channel: Option<u64>, body: &Body, options: &Options, rng: &mut Rng) {
   let current_ms = now();
   for attachment in body.uploads() {
      let Some(filename) = attachment.filename() else {
         continue;
      };
      if filename.is_empty() {
         continue;
      }
      let new = anonymise(&filename, options, rng);
      if attachment.set_filename(&new).is_ok() {
         PENDING.with_borrow_mut(|pending| pending.record_name(channel, &new, current_ms));
      }
   }
}

fn record_upload_response(channel: Option<u64>, body: &Body) {
   let Some(text) = body.text() else {
      return;
   };
   let Some(parsed) = Json::parse(&text) else {
      return;
   };
   let Some(attachments) = parsed
      .get("attachments")
      .filter(|items| items.kind() == Kind::Array)
   else {
      return;
   };
   let current_ms = now();
   PENDING.with_borrow_mut(|pending| {
      for item in attachments.items() {
         if let Some(upload_filename) = item.get("upload_filename").and_then(|value| value.text()) {
            pending.promote_upload(channel, &upload_filename, current_ms);
         }
      }
   });
}

fn rename_message_attachments(channel: Option<u64>, body: &Body) {
   for message in body.messages() {
      for attachment in message.attachments() {
         let Some(uploaded) = attachment.uploaded_filename() else {
            continue;
         };
         let Some(filename) = attachment.filename() else {
            continue;
         };
         let Some(name) = uploaded.rsplit('/').next() else {
            continue;
         };
         let matched =
            PENDING.with_borrow_mut(|pending| pending.take_upload(channel, &uploaded, name));
         if !matched && !alias_pattern(name) {
            continue;
         }
         if filename == name && attachment.title().is_none() {
            continue;
         }
         if attachment.set_filename(name).is_ok() {
            let _ = attachment.clear_title();
         }
      }
   }
}

struct AnonymiseFileNames;

#[sunbird_sdk::plugin(
   tags: Hook,
   settings: Options,
   grants: [discord_write],
   description: "Anonymises filenames of uploaded attachments while keeping their extensions",
   version: "1.2.0",
   author: "sh-ayu, amaanq, RedBoardDev",
)]
impl Plugin for AnonymiseFileNames {
   async fn init() -> Result<(), String> {
      let upload = intercept_requests(Hook::Upload.into(), &Route {
         method:   Some(Method::Post),
         endpoint: Api::Attachments.into(),
      });
      let upload_response = intercept_responses(Hook::UploadResponse.into(), &Route {
         method:   Some(Method::Post),
         endpoint: Api::Attachments.into(),
      });
      let message = intercept_requests(Hook::Message.into(), &Route {
         method:   Some(Method::Post),
         endpoint: Api::Messages.into(),
      });
      let edit = intercept_requests(Hook::Edit.into(), &Route {
         method:   Some(Method::Patch),
         endpoint: Api::Message.into(),
      });
      HOOKS.set(vec![upload, upload_response, message, edit]);
      Ok(())
   }

   fn discord_request(
      tag: Hook,
      request: Request,
      body: &Body,
   ) -> discord_write_handler::RequestVerdict {
      match tag {
         Hook::Upload => {
            let options = Options::load();
            let mut rng = Rng::new();
            anonymise_attachments(request.channel, body, &options, &mut rng);
         },
         Hook::Message | Hook::Edit => {
            rename_message_attachments(request.channel, body);
         },
         Hook::UploadResponse => {},
      }
      discord_write_handler::RequestVerdict::Keep
   }

   async fn discord_rewrite_response(
      tag: Hook,
      request: Request,
      status: u16,
      body: &Body,
   ) -> Option<Response> {
      if matches!(tag, Hook::UploadResponse) && (200..300).contains(&status) {
         record_upload_response(request.channel, body);
      }
      None
   }
}
