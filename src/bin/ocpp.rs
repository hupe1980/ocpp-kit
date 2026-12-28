//! `ocpp` — a small command-line tool for working with OCPP traffic.
//!
//! ```text
//! ocpp actions  [--version 2.1] [--block K]      list the action set
//! ocpp validate [--version 2.1] --action X [--response] [FILE]
//! ocpp generate [--version 2.1] --action X [--response] [--seed N] [--count N] [--hostile]
//! ocpp frame    [--version 2.1] [FILE]           explain an OCPP-J frame
//! ocpp replay   [--version 2.1] [--lenient] FILE  check a whole capture
//! ocpp csms     [--bind 127.0.0.1:9000]          run a mock CSMS
//! ocpp station  --url ws://… --identity CS-0001  run a mock Charging Station
//! ```
//!
//! `FILE` may be `-`, which reads standard input.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::process::ExitCode;

use ocpp_kit::RawValue;
use ocpp_kit::decode::DecodeOptions;
use ocpp_kit::engine::{CallOptions, IncomingRequest};
use ocpp_kit::message::ActionName;
use ocpp_kit::metering::SignedMeterValue;
use ocpp_kit::rpc::{CallError, Frame};
use ocpp_kit::transport::{
    Auth, AuthOutcome, BasicAuthPassword, BoxFuture, Csms, Ctx, Handler, SecurityProfile,
    SessionEvent, Station,
};
use ocpp_kit::types::DateTime;
use ocpp_kit::{Version, v1_6, v2_0_1, v2_1};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut args = Args::new(args);
    let command = args.next_positional().unwrap_or_else(|| "help".to_string());

    let result = match command.as_str() {
        "actions" => actions(&mut args),
        "validate" => validate(&mut args),
        "generate" => generate(&mut args),
        "frame" => frame(&mut args),
        "replay" => replay(&mut args),
        "signed" => signed(&mut args),
        "csms" => run_csms(&mut args),
        "station" => run_station(&mut args),
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown command {other:?}; try `ocpp help`")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "\
ocpp {version} — Open Charge Point Protocol tooling

USAGE:
  ocpp actions  [--version 1.6|2.0.1|2.1] [--block <B>]
  ocpp validate [--version <V>] --action <A> [--response] [--lenient|--pedantic] [FILE]
  ocpp generate [--version <V>] --action <A> [--response] [--seed <N>] [--count <N>] [--hostile]
  ocpp frame    [--version <V>] [FILE]
  ocpp replay   [--version <V>] [--lenient] <FILE>
  ocpp signed   [--key <PUBLICKEY>] [FILE]
  ocpp csms     [--bind <ADDR>] [--version <V>]...
  ocpp station  --url <URL> --identity <ID> [--password <PW>] [--version <V>]...

`signed` reads a SignedMeterValueType object — or a 1.6 SignedData `value` string —
and reports the record and the public key as the station meant them.

`generate` prints valid payloads, one per line — the same for the same seed. With
`--hostile`, each is broken in one field and printed with what was changed and the
answer a conforming peer gives, as one JSON object: payload, pointer, mutation, verdict.

FILE defaults to `-`, which reads standard input.
A capture for `replay` is one OCPP-J frame per line; a line may be prefixed with
`>` (to the peer) or `<` (from the peer), which is ignored.",
        version = ocpp_kit::VERSION
    );
}

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

fn actions(args: &mut Args) -> Result<(), String> {
    let version = args.version()?;
    let block = args.value("--block")?;
    args.finish()?;
    println!("{:<36} {:<24} {:<7} DIRECTION", "ACTION", "BLOCK", "KIND");
    let rows = match version {
        Version::V1_6 => describe(v1_6::Action::ALL),
        Version::V2_0_1 => describe(v2_0_1::Action::ALL),
        Version::V2_1 => describe(v2_1::Action::ALL),
        _ => Vec::new(),
    };
    let mut shown = 0;
    for (name, block_id, kind, direction) in rows {
        if block.as_deref().is_some_and(|filter| filter != block_id) {
            continue;
        }
        println!("{name:<36} {block_id:<24} {kind:<7} {direction}");
        shown += 1;
    }
    println!("\n{shown} action(s) in OCPP {version}");
    Ok(())
}

fn describe<A: ActionName>(
    actions: &'static [A],
) -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    actions
        .iter()
        .map(|action| {
            let kind = match action.kind() {
                ocpp_kit::message::MessageKind::Call => "CALL",
                ocpp_kit::message::MessageKind::Send => "SEND",
            };
            let direction = match action.origin() {
                ocpp_kit::message::Origin::ChargingStation => "CS  -> CSMS",
                ocpp_kit::message::Origin::Csms => "CSMS -> CS",
                ocpp_kit::message::Origin::Both => "either",
            };
            (action.as_str(), action.block(), kind, direction)
        })
        .collect()
}

fn generate(args: &mut Args) -> Result<(), String> {
    use ocpp_kit::testkit::{Gen, Verdict};

    let version = args.version()?;
    let action = args.value("--action")?.ok_or("--action is required")?;
    let response = args.flag("--response");
    let hostile = args.flag("--hostile");
    let seed: u64 = args.value("--seed")?.map_or(Ok(0), |s| {
        s.parse()
            .map_err(|_| format!("--seed {s:?} is not a number"))
    })?;
    let count: u64 = args.value("--count")?.map_or(Ok(1), |s| {
        s.parse()
            .map_err(|_| format!("--count {s:?} is not a number"))
    })?;
    args.finish()?;

    let missing = || {
        format!(
            "OCPP {version} has no {action}{}; try `ocpp actions --version {version}`",
            if response { " response" } else { "" }
        )
    };
    // Buffered, and a closed pipe (`| head`) ends the stream instead of panicking.
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for n in 0..count {
        let mut g = Gen::new(seed.wrapping_add(n));
        let line = if hostile {
            let case = if response {
                g.hostile_response(version, &action)
            } else {
                g.hostile_request(version, &action)
            }
            .ok_or_else(missing)?;
            // Short fields first, so a terminal shows what happened before the payload.
            let verdict = match &case.verdict {
                Verdict::Valid => r#""verdict":"Valid""#.to_string(),
                Verdict::Invalid(error) => format!(
                    r#""verdict":"{:?}","reason":{}"#,
                    case.verdict
                        .error_code()
                        .expect("an invalid verdict has a code"),
                    serde_json::Value::from(error.to_string())
                ),
            };
            format!(
                r#"{{"pointer":{},"mutation":"{:?}",{verdict},"payload":{}}}"#,
                serde_json::Value::from(case.mutation.pointer.as_str()),
                case.mutation.kind,
                case.payload.get()
            )
        } else {
            let payload = if response {
                g.response(version, &action)
            } else {
                g.request(version, &action)
            }
            .ok_or_else(missing)?;
            payload.get().to_owned()
        };
        if let Err(error) = writeln!(out, "{line}") {
            return closed_pipe(&error);
        }
    }
    out.flush().or_else(|error| closed_pipe(&error))
}

/// A reader that stopped reading is not an error.
fn closed_pipe(error: &std::io::Error) -> Result<(), String> {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        Ok(())
    } else {
        Err(format!("writing to stdout: {error}"))
    }
}

fn validate(args: &mut Args) -> Result<(), String> {
    let version = args.version()?;
    let action = args.value("--action")?.ok_or("--action is required")?;
    let response = args.flag("--response");
    let options = args.decode_options();
    let text = read_input(args)?;
    let payload = RawValue::from_string(text).map_err(|error| format!("not JSON: {error}"))?;

    match transcode(version, &action, response, &payload, &options) {
        Ok(normalized) => {
            let pretty: serde_json::Value =
                serde_json::from_str(normalized.get()).map_err(|error| error.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&pretty).map_err(|e| e.to_string())?
            );
            eprintln!(
                "ok: valid {action}{} for OCPP {version}",
                if response { "Response" } else { "Request" }
            );
            Ok(())
        }
        Err(error) => {
            let call_error = CallError::from(error.clone());
            Err(format!(
                "{error}\n  OCPP error code: {}\n  path: {}",
                call_error.code.as_wire(version),
                if error.path.is_empty() {
                    "<root>"
                } else {
                    &error.path
                }
            ))
        }
    }
}

/// Reads a signed meter value the way a CSMS has to, and says what it found.
///
/// The two fields both hide something. `signedMeterData` is specified as Base64 but is often
/// sent as `OCMF|…` text; `publicKey` is specified as an `oca:` envelope but is often sent as
/// Base64 over plain hexadecimal, and the envelope's *printed* form is what a customer
/// compares against the label on the meter. Getting either wrong is quiet: the station keeps
/// sending and its sessions stop being billable. This is the loop for finding out which shape
/// a particular station uses, before writing an integration around a guess.
fn signed(args: &mut Args) -> Result<(), String> {
    // `--key` on its own is the common case in the field — an operator has one key from a
    // station and wants to know what it decodes to — so it does not also wait on stdin.
    let key = args.value("--key")?;
    let value = if key.is_some() {
        args.finish()?;
        None
    } else {
        let text = read_input(args)?;
        let text = text.trim();
        // Both shapes a signed meter value arrives in: the 2.x object, and the 1.6 string
        // that holds the same object. A `value` string lifted out of a capture arrives with
        // its JSON quoting still on, so that comes off first.
        let document = serde_json::from_str::<String>(text).unwrap_or_else(|_| text.to_owned());
        Some(SignedMeterValue::from_signed_data(&document).map_err(|error| error.to_string())?)
    };

    if let Some(value) = &value {
        println!("encodingMethod: {}", show(value.encoding_method.as_deref()));
        println!("signingMethod:  {}", show(value.signing_method.as_deref()));
        if let Ok(record) = value.decoded_str() {
            let shape = if record.starts_with("OCMF|") {
                "OCMF text"
            } else {
                "text"
            };
            println!("record:         {} bytes, {shape}", record.len());
            println!("\n{record}");
        } else {
            // Not UTF-8, so a binary encoding: the bytes are all there is to report.
            let bytes = value.decoded().map_err(|error| error.to_string())?;
            println!("record:         {} bytes, not text", bytes.len());
        }
    }

    let field = key
        .as_deref()
        .or_else(|| value.as_ref().and_then(|value| value.public_key.as_deref()));
    match field.map(ocpp_kit::metering::decode_public_key) {
        None => println!("publicKey:      absent"),
        Some(Err(error)) => println!("publicKey:      unreadable — {error}"),
        Some(Ok(public_key)) => {
            println!(
                "publicKey:      {} bytes, sent as {:?}",
                public_key.bytes.len(),
                public_key.shape
            );
            if let Some(printed) = &public_key.printed {
                // What a customer compares against the label on the certified meter.
                println!("  printed:      {printed}");
            }
            if let Some(encoding) = &public_key.encoding {
                println!("  encoding:     {encoding}");
            }
            if let Some(content_type) = &public_key.content_type {
                println!("  contentType:  {content_type}");
            }
            println!("  hex:          {}", hex(&public_key.bytes));
        }
    }
    eprintln!(
        "note: the key is what the station *claims*. Verify against one obtained out of band."
    );
    Ok(())
}

fn show(value: Option<&str>) -> &str {
    value.unwrap_or("<absent>")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02X}");
    }
    out
}

fn transcode(
    version: Version,
    action: &str,
    response: bool,
    payload: &RawValue,
    options: &DecodeOptions,
) -> Result<Box<RawValue>, ocpp_kit::decode::DecodeError> {
    macro_rules! dispatch {
        ($module:ident) => {{
            let action = $module::Action::from_wire(action).ok_or_else(|| {
                ocpp_kit::decode::DecodeError::new(
                    ocpp_kit::decode::DecodeErrorKind::UnsupportedAction,
                    "",
                    format!("OCPP {version} has no action {action:?}"),
                )
            })?;
            if response {
                $module::transcode_response(action, payload, options)
            } else {
                $module::transcode_request(action, payload, options)
            }
        }};
    }
    match version {
        Version::V1_6 => dispatch!(v1_6),
        Version::V2_0_1 => dispatch!(v2_0_1),
        _ => dispatch!(v2_1),
    }
}

fn frame(args: &mut Args) -> Result<(), String> {
    let version = args.version()?;
    let text = read_input(args)?;
    describe_frame(version, text.trim(), &args.decode_options()).map(|line| println!("{line}"))
}

fn describe_frame(version: Version, text: &str, options: &DecodeOptions) -> Result<String, String> {
    let frame = Frame::parse(text, version).map_err(|error| {
        format!(
            "{error} (would answer {} with id {})",
            error.error_code().as_wire(version),
            error.reply_id()
        )
    })?;
    let summary = match &frame {
        Frame::Call {
            id,
            action,
            payload,
        }
        | Frame::Send {
            id,
            action,
            payload,
        } => {
            // Check the payload against the types, so a capture is validated and not just parsed.
            let direction = match ocpp_kit::actions::origin(version, action) {
                Some(origin) => format!("{origin:?}"),
                None => "unknown action".to_string(),
            };
            let line = format!("{} {id} {action} [{direction}]", frame.message_type());
            // A payload that does not decode is a problem exactly like a frame that does not
            // parse: it counts towards `replay`'s total and makes `inspect` exit non-zero.
            match transcode(version, action, false, payload, options) {
                Ok(_) => format!("{line} valid"),
                Err(error) => return Err(format!("{line} INVALID: {error}")),
            }
        }
        Frame::CallResult { id, payload } => {
            format!(
                "{} {id} ({} bytes) — the action is only known from the matching CALL",
                frame.message_type(),
                payload.get().len()
            )
        }
        Frame::CallError { id, error } | Frame::CallResultError { id, error } => {
            format!(
                "{} {id} {} {:?}",
                frame.message_type(),
                error.code.as_wire(version),
                error.description
            )
        }
    };
    Ok(summary)
}

fn replay(args: &mut Args) -> Result<(), String> {
    let version = args.version()?;
    let options = args.decode_options();
    let text = read_input(args)?;

    let mut checked = 0usize;
    let mut failed = 0usize;
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        // Captures often mark direction with `>` / `<`; strip it.
        let line = line
            .strip_prefix('>')
            .or_else(|| line.strip_prefix('<'))
            .unwrap_or(line)
            .trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        checked += 1;
        match describe_frame(version, line, &options) {
            Ok(summary) => println!("{:>5}: {summary}", number + 1),
            Err(error) => {
                failed += 1;
                println!("{:>5}: {error}", number + 1);
            }
        }
    }
    println!("\n{checked} frame(s), {failed} problem(s)");
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} frame(s) did not check out"))
    }
}

fn run_csms(args: &mut Args) -> Result<(), String> {
    let bind = args
        .value("--bind")?
        .unwrap_or_else(|| "127.0.0.1:9000".to_string());
    let addr = bind
        .parse()
        .map_err(|_| format!("{bind} is not an address"))?;
    let versions = args.versions()?;
    args.finish()?;

    let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
    runtime.block_on(async move {
        let csms = Csms::builder()
            .bind(addr)
            .versions(versions)
            .authenticate(|auth: Auth| async move {
                eprintln!(
                    "station {} connecting from {} ({})",
                    auth.identity, auth.remote, auth.profile
                );
                AuthOutcome::accept()
            })
            .handler(Mock)
            .build()
            .map_err(|error| error.to_string())?;

        let mut events = csms.handle().events();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    SessionEvent::Opened {
                        identity, version, ..
                    } => {
                        eprintln!("+ {identity} (OCPP {version})");
                    }
                    SessionEvent::Closed {
                        identity, reason, ..
                    } => {
                        eprintln!("- {identity}: {reason}");
                    }
                    SessionEvent::RateLimited { identity } => {
                        eprintln!("! {identity} is over its message rate");
                    }
                    other => eprintln!("  {other:?}"),
                }
            }
        });

        eprintln!("mock CSMS listening on {addr}");
        csms.serve().await.map_err(|error| error.to_string())
    })
}

fn run_station(args: &mut Args) -> Result<(), String> {
    let url = args.value("--url")?.ok_or("--url is required")?;
    let identity = args.value("--identity")?.ok_or("--identity is required")?;
    let password = args.value("--password")?;
    let versions = args.versions()?;
    args.finish()?;
    let preferred = *versions
        .first()
        .ok_or("at least one --version is required")?;

    let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
    runtime.block_on(async move {
        let mut builder = Station::builder()
            .identity(&identity)
            .map_err(|error| error.to_string())?
            .url(url)
            .versions(versions)
            .handler(Mock);
        builder = match password {
            Some(password) => builder
                .security_profile(SecurityProfile::BasicAuth)
                .password(
                    BasicAuthPassword::for_version(preferred, &password)
                        .map_err(|error| error.to_string())?,
                ),
            None => builder
                .security_profile(SecurityProfile::BasicAuth)
                .password(BasicAuthPassword::raw(Vec::new())),
        };
        let station = builder.build().map_err(|error| error.to_string())?;
        let handle = station.spawn().map_err(|error| error.to_string())?;

        let mut events = handle.events();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                eprintln!("  {event:?}");
            }
        });

        // A mock station does the one thing every station must do first. Its payload depends
        // on the version, which is only known once the CSMS has chosen one.
        let version = handle
            .wait_connected()
            .await
            .map_err(|ended| ended.to_string())?;
        let payload = if version == Version::V1_6 {
            r#"{"chargePointVendor":"ocpp-kit","chargePointModel":"ocpp"}"#
        } else {
            r#"{"reason":"PowerUp","chargingStation":{"vendorName":"ocpp-kit","model":"ocpp"}}"#
        };
        let payload =
            RawValue::from_string(payload.to_owned()).map_err(|error| error.to_string())?;
        let answer = handle
            .call_raw("BootNotification", payload, CallOptions::default())
            .await
            .map_err(|error| error.to_string())?;
        let boot = answer.payload().map_or("no answer", RawValue::get);
        println!("boot (OCPP {version}): {boot}");

        Err(handle.closed().await.to_string())
    })
}

/// Accepts a `BootNotification`, answers a `Heartbeat`, and acknowledges whatever the schema
/// lets it acknowledge with an empty response. Everything else is `NotSupported`: a mock that
/// made up a status would be pretending to implement the protocol.
struct Mock;

impl Handler for Mock {
    fn on_request(
        &self,
        ctx: Ctx,
        request: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
        Box::pin(async move {
            eprintln!("  <- {} {}", request.action, request.payload.get());
            let now = DateTime::now();
            let answer = match request.action.as_str() {
                "BootNotification" => {
                    format!(r#"{{"status":"Accepted","currentTime":"{now}","interval":300}}"#)
                }
                "Heartbeat" => format!(r#"{{"currentTime":"{now}"}}"#),
                _ => "{}".to_owned(),
            };
            RawValue::from_string(answer)
                .ok()
                .and_then(|answer| {
                    let strict = DecodeOptions::strict();
                    transcode(ctx.version(), &request.action, true, &answer, &strict).ok()
                })
                .ok_or_else(|| CallError::not_supported(&request.action))
        })
    }
}

// ---------------------------------------------------------------------------
// a very small argument parser
// ---------------------------------------------------------------------------

struct Args {
    items: Vec<String>,
}

impl Args {
    fn new(items: Vec<String>) -> Self {
        Self { items }
    }

    fn next_positional(&mut self) -> Option<String> {
        let index = self.items.iter().position(|item| !item.starts_with("--"))?;
        Some(self.items.remove(index))
    }

    fn flag(&mut self, name: &str) -> bool {
        match self.items.iter().position(|item| item == name) {
            Some(index) => {
                self.items.remove(index);
                true
            }
            None => false,
        }
    }

    /// Takes `--name VALUE`.
    ///
    /// `Ok(None)` means the flag was not given at all; a flag with nothing after it is an
    /// error, not an absent one, because silently treating `--action` as unset produces a
    /// message about the wrong thing.
    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        let Some(index) = self.items.iter().position(|item| item == name) else {
            return Ok(None);
        };
        self.items.remove(index);
        if index < self.items.len() {
            Ok(Some(self.items.remove(index)))
        } else {
            Err(format!("{name} needs a value"))
        }
    }

    /// Fails if any option was not consumed.
    ///
    /// A mistyped flag that is silently ignored is worse here than almost anywhere else: `
    /// --pedntic` would report a payload as valid under rules the user asked not to use, and
    /// nothing in the output would say so.
    fn finish(&self) -> Result<(), String> {
        match self.items.iter().find(|item| item.starts_with('-')) {
            Some(unknown) => Err(format!("unknown option {unknown:?}; try `ocpp help`")),
            None => Ok(()),
        }
    }

    fn values(&mut self, name: &str) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        while let Some(value) = self.value(name)? {
            out.push(value);
        }
        Ok(out)
    }

    fn version(&mut self) -> Result<Version, String> {
        match self.value("--version")? {
            Some(value) => value
                .parse()
                .map_err(|_| format!("unknown OCPP version {value:?}")),
            None => Ok(Version::V2_1),
        }
    }

    fn versions(&mut self) -> Result<Vec<Version>, String> {
        let values = self.values("--version")?;
        if values.is_empty() {
            return Ok(alloc_default());
        }
        values
            .iter()
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| format!("unknown OCPP version {value:?}"))
            })
            .collect()
    }

    fn decode_options(&mut self) -> DecodeOptions {
        if self.flag("--lenient") {
            DecodeOptions::lenient()
        } else if self.flag("--pedantic") {
            DecodeOptions::pedantic()
        } else {
            DecodeOptions::strict()
        }
    }
}

/// The versions a mock peer offers when none is named: everything, newest first.
fn alloc_default() -> Vec<Version> {
    vec![Version::V2_1, Version::V2_0_1, Version::V1_6]
}

fn read_input(args: &mut Args) -> Result<String, String> {
    let path = args.next_positional().unwrap_or_else(|| "-".to_string());
    // Every option a file-taking command understands has been consumed by now, so anything
    // left over is a typo — and a typo in `--pedantic` would otherwise report a payload as
    // valid under rules the caller asked not to use.
    args.finish()?;
    if path == "-" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|error| error.to_string())?;
        Ok(text)
    } else {
        std::fs::read_to_string(&path).map_err(|error| format!("{path}: {error}"))
    }
}
