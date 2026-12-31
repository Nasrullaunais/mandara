//! Mandara Lock — the screen locker.
//!
//! `mandara lock` locks the session with `ext-session-lock-v1` (one lock
//! surface per output, see [`mandara_core::session_lock`]) and checks the
//! password with PAM ([`pam`]) on a worker thread. It is its own process,
//! like every Wayland locker: if it ever crashed, the compositor keeps the
//! session locked, and the shell (which spawned it) starts a new one; after
//! repeated crashes with the full look it starts a bare one (default look,
//! no wallpaper, avatar or widgets) before it gives up.
//!
//! The lock request goes out first: the config, theme, fonts, avatar and
//! wallpaper load only once the compositor confirmed the lock (the outputs
//! are plain black until then), so a slow disk or a broken asset delays the
//! look, never the lock. A password check that hangs (a PAM module waiting
//! on the network or a token) is abandoned after [`AUTH_TIMEOUT`], or on Esc,
//! and the next attempt gets a fresh worker.
//!
//! The look follows the Mandara design system, painted in software
//! ([`paint`]) because GPUI cannot host lock surfaces: the blurred,
//! palette-scrimmed wallpaper with anti-banding grain, a big tabular clock
//! and localized date, the avatar with an accent-gradient rim, and a
//! chromatic-glass password pill whose shapes pop in on a spring. A wrong
//! password shakes the pill (damped spring impulse) and flashes its rim
//! coral; success fades everything up and away before unlocking.
//!
//! `mandara lock --demo` (or `mandara msg lock --demo`) previews the very
//! same screen on overlay layer surfaces without locking anything: any
//! non-empty password "unlocks", Esc closes it, and it closes itself after
//! `--timeout` seconds (60 by default).
//!
//! In the shell, `mandara msg lock` spawns the locker, and logind lock
//! requests (`loginctl lock-session`, idle daemons, the session menu's Lock)
//! do too while `general.lock_screen` is on.

mod cache;
mod grace;
pub mod look;
mod material;
mod design;
pub mod paint;
pub mod pam;
pub mod pam_inspect;
mod scan;
mod wake;
#[cfg(target_os = "linux")]
mod adopt;
/// Without `/proc` and pidfds no running locker is adopted.
#[cfg(not(target_os = "linux"))]
mod adopt {
    pub fn marker_locker() -> Option<u32> {
        None
    }

    pub fn marker_holder() -> Option<u32> {
        None
    }

    /// Without `/proc` a locker can't be told from another process, so one
    /// that claimed a grace is taken at its word.
    pub fn is_running_locker(_pid: u32) -> bool {
        true
    }

    pub fn adopt_running_locker() {}

    pub fn watch(_pid: u32) -> bool {
        false
    }
}

use std::os::fd::BorrowedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[cfg(test)]
use mandara_config::desktop::LockBiometricTrigger;
use mandara_core::session_lock::{
    AppControl, DamageList, DamageRect, DisplayPower, KeyInput, KeyboardState, LockApp, LockMode,
    LockOutcome, SurfaceInfo,
};
use mandara_core::password_symbols::{self as symbols, Fades, Row, Symbol};
use mandara_core::{FrameClock, SpringConfig, SpringValue};
use mandara_i18n::{t, tk};
use mandara_plugins::{ArgKind, ArgSpec, CommandSpec, PluginRegistry};
use mandara_services::accounts::PasswdEntry;
use mandara_services::sleep::SleepEvent;
use mandara_theme::{Color, MandaraPalette, ThemeEngine};
use serde_json::json;
use tiny_skia::{Pixmap, PixmapMut};
use xkbcommon_keysyms as keys;
use zeroize::{Zeroize as _, Zeroizing};

pub use self::pam::DemoScanMode;
pub use self::scan::ScanModality;

use self::paint::{Font, TextPainter};
use self::pam::{AuthEvent, AuthPoll, AuthResult, AuthWorker, Authenticator, DemoAuthenticator, DemoCancel, PamAuthenticator, PamPrompt};

/// Fake PAM round-trip of the lock-screen preview.
const DEMO_AUTH_DELAY: Duration = Duration::from_millis(450);
const DEMO_SCAN_DELAY: Duration = Duration::from_millis(1100);
const BIOMETRIC_MISS_MIN_ELAPSED: Duration = Duration::from_millis(150);
/// The lock-screen preview closes itself after this long unless the caller sets a timeout.
const DEMO_TIMEOUT: Duration = Duration::from_secs(60);
/// Wake-up period while animating (~120 Hz frame pacing).
const ANIMATION_TICK: Duration = Duration::from_millis(8);
/// Crash-loop guard: restarts counted within this window.
const RESTART_WINDOW: Duration = Duration::from_secs(60);
/// Crash-loop guard: restarts of one kind of locker allowed within
/// [`RESTART_WINDOW`] before the next fallback (or giving up).
const MAX_RESTARTS: usize = 5;
/// How long a password check may run before the lock screen stops waiting
/// for it and offers another try. A PAM stack that needs the network or a
/// token can be slow, but the screen must never stay on "checking" for good.
const AUTH_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a PAM prompt may sit unanswered without a key press before the
/// lock screen abandons the attempt and returns to the normal password field,
/// so walking away mid-flow cannot leave a follow-up step open indefinitely.
const PROMPT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// How often a screen that is otherwise idle looks for work that finishes
/// on another thread (the wallpaper) or for the compositor's confirmation.
const LOAD_POLL: Duration = Duration::from_millis(50);
/// How often an idle screen with lock widgets looks for their new data.
const WIDGET_POLL: Duration = Duration::from_secs(1);
const BATTERY_REFRESH: Duration = Duration::from_secs(5);
const MAX_BACKGROUNDS: usize = 4;
pub(super) const MAX_AUTH_SHAKE_PX: f32 = 100.0;
const AUTH_LOWER_BELOW_PX: f32 = 84.0;
const WRONG_PASSWORD_SHAKE: f32 = -2600.0;
/// Slack after a clock boundary, so the wake lands just after the change
/// and never just before it.
const TICK_SLACK_MS: u64 = 5;
/// Milliseconds in a second and in a minute (clock boundaries).
const MS_PER_SECOND: u64 = 1000;
const MS_PER_MINUTE: u64 = 60 * MS_PER_SECOND;
/// Edge of the decoded avatar, physical px.
const AVATAR_PX: u32 = 256;
/// Set (to `1`) for the bare locker the supervisor falls back to when the
/// full one keeps crashing: default look, no wallpaper, avatar or widgets.
const MINIMAL_ENV: &str = "MANDARA_LOCK_MINIMAL";
/// Set (to `1`) when the shell spawns the locker from its `lock_before_sleep`
/// path so `WakeGuard` arms deterministically before logind's sleep inhibitor
/// is released (covering fast suspends and FreeBSD ConsoleKit2 alike).
const BEFORE_SLEEP_ENV: &str = "MANDARA_LOCK_BEFORE_SLEEP";
/// Software-brightness overlay alpha (0–1) the shell passes to its locker.
const SOFT_ALPHA_ENV: &str = "MANDARA_SOFT_BRIGHTNESS_ALPHA";

/// Keysyms the lock screen reacts to (from `xkbcommon/xkbcommon-keysyms.h`).
mod xkbcommon_keysyms {
    pub const BACKSPACE: u32 = 0xff08;
    pub const RETURN: u32 = 0xff0d;
    pub const KP_ENTER: u32 = 0xff8d;
    pub const ESCAPE: u32 = 0xff1b;
    #[cfg(test)]
    pub const SHIFT_L: u32 = 0xffe1;
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum DemoBiometric {
    #[default]
    Auto,
    Face,
    Fingerprint,
    Key,
    Generic,
}

/// Options for `mandara lock`.
#[derive(Clone, Debug, Default)]
pub struct LockOptions {
    /// Preview on overlay surfaces; nothing is locked and any password works.
    pub demo: bool,
    /// Demo only: close after this long (default 60 s). Ignored for a real
    /// lock, which never unlocks by itself.
    pub timeout: Option<Duration>,
    pub design: Option<mandara_config::desktop::LockDesign>,
    pub demo_scan: Option<DemoScanMode>,
    pub demo_biometric: Option<DemoBiometric>,
}

/// How solid the empty field's hint is.
const HINT_ALPHA: f32 = 0.75;
/// Text size inside the password field (placeholder and symbols), logical px.
const PASSWORD_TEXT_PX: f32 = 15.0;
/// The longest password accepted (keeps a stuck key from growing forever).
const MAX_PASSWORD: usize = 512;
// Layout: Mandara Login's proportions (`mandara_config::login_layout`),
// so locking and logging in look like one screen.
use mandara_config::login_layout as L;
const SHAKE: SpringConfig = SpringConfig::new(620.0, 13.0, 1.0);
const REVEAL: SpringConfig = SpringConfig::new(170.0, 22.0, 1.0);
const EXIT: SpringConfig = SpringConfig::new(240.0, 31.0, 1.0);
/// Scrim alpha per unit of `lock.dim` at the top and bottom of the screen.
const SCRIM_TOP: f32 = 0.97;
const SCRIM_BOTTOM: f32 = 1.89;
/// The lock clock's pattern when a custom one is invalid.
const LOCK_TIME_FALLBACK: &str = "%H:%M";
/// Clock size relative to the default for the compact style.
const COMPACT_CLOCK: f32 = 0.45;
/// Stacked clock: line height relative to the digits and weight.
const STACK_LINE: f32 = 0.86;
const STACK_WEIGHT: u16 = 600;
const BADGE_MARGIN_PX: f32 = 6.0;
const BADGE_GLYPH_RATIO: f32 = 0.48;
const BADGE_ACTION_RATIO: f32 = 0.45;
const BADGE_PADLOCK_RATIO: f32 = 0.50;
const BADGE_PADLOCK_ALPHA: f32 = 0.85;
const AVATAR_RIM_OFFSET_PX: f32 = 3.0;
const PILL_MERIDIAN_BOTTOM_MARGIN_PX: f32 = 8.0;
const PILL_HALO_CLEARANCE_PX: f32 = 6.0;
const PILL_HALO_GAP_EXTRA_PX: f32 = 16.0;
const PILL_LIFT_FACTOR: f32 = 0.5;

/// How long until the lock clock changes: the next second boundary when it
/// shows seconds, else the next minute boundary, plus [`TICK_SLACK_MS`] so
/// the wake lands after the change. `second` and `subsec_ms` are the
/// clock's current second of the minute and millisecond of the second.
fn until_next_tick(second: u32, subsec_ms: u32, seconds: bool) -> Duration {
    let (span, into) = if seconds {
        (MS_PER_SECOND, u64::from(subsec_ms))
    } else {
        (MS_PER_MINUTE, u64::from(second) * MS_PER_SECOND + u64::from(subsec_ms))
    };
    // A leap second reads as second 60 or millisecond 1000+: stay in range.
    Duration::from_millis(span - into % span + TICK_SLACK_MS)
}

fn validate_options(options: &LockOptions) -> anyhow::Result<()> {
    if !options.demo && (options.design.is_some() || options.demo_scan.is_some() || options.demo_biometric.is_some()) {
        anyhow::bail!("--design, --demo-scan and --demo-biometric are only available with --demo");
    }
    Ok(())
}

struct DemoRun {
    deadline: Instant,
    timeout: Duration,
    scan: Option<DemoScanMode>,
    biometric: Option<DemoBiometric>,
}

fn resolve_initial_modality(demo: &Option<DemoRun>, minimal: bool, animation_enabled: bool) -> (ScanModality, bool) {
    resolve_modality_with(demo, minimal, animation_enabled, || pam_inspect::inspect_system().primary_biometric())
}

fn resolve_modality_with(
    demo: &Option<DemoRun>,
    minimal: bool,
    animation_enabled: bool,
    inspect_primary: impl FnOnce() -> Option<pam_inspect::BiometricKind>,
) -> (ScanModality, bool) {
    if minimal || !animation_enabled {
        return (ScanModality::Generic, false);
    }
    if let Some(run) = demo {
        return match run.biometric {
            Some(DemoBiometric::Face) => (ScanModality::Face, true),
            Some(DemoBiometric::Fingerprint) => (ScanModality::Fingerprint, true),
            Some(DemoBiometric::Key) => (ScanModality::SecurityKey, true),
            Some(DemoBiometric::Generic) => (ScanModality::Generic, true),
            None | Some(DemoBiometric::Auto) => {
                let resolved = match inspect_primary() {
                    Some(kind) => ScanModality::from_biometric_kind(Some(kind)),
                    None => ScanModality::Face,
                };
                (resolved, false)
            }
        };
    }
    (ScanModality::from_biometric_kind(inspect_primary()), false)
}

/// Runs the locker (the `mandara lock` subcommand).
pub fn run(options: LockOptions) -> anyhow::Result<()> {
    validate_options(&options)?;
    if !options.demo && mandara_compositor::detect() == Some(mandara_compositor::CompositorKind::KWin) {
        if !mandara_services::sleep::dry_run() { mandara_services::plasma_lock::lock().map_err(anyhow::Error::msg)?; }
        return Ok(());
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        anyhow::bail!("Mandara Lock requires a Wayland session (WAYLAND_DISPLAY is not set)");
    }
    if options.demo {
        let timeout = options.timeout.unwrap_or(DEMO_TIMEOUT);
        let demo = DemoRun {
            deadline: Instant::now() + timeout,
            timeout,
            scan: options.demo_scan,
            biometric: options.demo_biometric,
        };
        let mut screen = build_demo_screen(demo, options.design);
        log_outcome(mandara_core::session_lock::run(LockMode::Demo, &mut screen)?);
        return Ok(());
    }
    // Asked for by hand or by another program (an idle daemon's before-sleep
    // command): a locker that is already running needs the password now. One
    // that is unlocking can't be stopped, and the compositor would refuse
    // this lock while it runs: lock right after it instead.
    if !grace::given() && grace::revoke() {
        wait_for_unlock();
    }
    // The lock request goes out before anything is loaded (see
    // [`SessionLocker`]).
    let mut locker = SessionLocker::new(
        std::env::var_os(MINIMAL_ENV).is_some_and(|v| v == "1"),
        std::env::var_os(BEFORE_SLEEP_ENV).is_some_and(|v| v == "1"),
    );
    match mandara_core::session_lock::run(LockMode::Session, &mut locker) {
        Ok(outcome) => {
            let _ = std::fs::remove_file(locked_marker());
            log_outcome(outcome);
            Ok(())
        }
        // The lock request was sent and never resolved: the compositor holds
        // (or is about to hold) the session locked with nobody to unlock it.
        // Keep the marker (the session is locked) and ask the shell for a
        // new locker.
        Err(err) if err.locked => {
            tracing::error!("lock screen failed while locked: {err:#}");
            std::process::exit(RELOCK_EXIT);
        }
        Err(err) => {
            // Refused because another locker runs: the marker is that one's,
            // and it may have been given a grace since this one asked.
            if std::fs::read_to_string(locked_marker()).is_ok_and(|pid| pid == std::process::id().to_string()) {
                let _ = std::fs::remove_file(locked_marker());
            }
            if !grace::given() {
                grace::revoke();
            }
            Err(err.into())
        }
    }
}

fn log_outcome(outcome: LockOutcome) {
    match outcome {
        LockOutcome::Unlocked => tracing::info!("lock screen: unlocked"),
        LockOutcome::EndedByCompositor => tracing::warn!("lock screen: the compositor ended the lock"),
    }
}

fn build_demo_screen(demo: DemoRun, design: Option<mandara_config::desktop::LockDesign>) -> LockScreen {
    let mut cfg = mandara_config::ConfigStore::open_default()
        .map(|s| (*s.snapshot()).clone())
        .unwrap_or_default();
    if let Some(design) = design {
        cfg.lock.design = design;
    }
    build_screen_with_config(Some(demo), false, &cfg)
}

/// Everything the lock screen needs from the config, the theme, the user's
/// files and fonts. This is the slow, fallible part of starting: it never
/// runs before the lock request is sent. `minimal` skips what could be what
/// keeps the locker crashing (theme engine, wallpaper, avatar, widgets,
/// custom look) and draws the default look.
fn build_screen_with_config(
    demo: Option<DemoRun>,
    minimal: bool,
    cfg: &mandara_config::ShellConfig,
) -> LockScreen {
    mandara_i18n::set_language(cfg.general.locale.lang());
    // Date language (Studio → Date, time & location): this process never
    // runs `style::init`, so set it here too.
    crate::widgets::clock::set_locale_override(&cfg.datetime.time_locale);
    if !minimal {
        mandara_core::spring::set_time_scale(cfg.motion.speed);
    }
    let dark = cfg.theme.mode.is_dark();
    let palette = if minimal {
        mandara_theme::engine::default_palette(dark)
    } else {
        ThemeEngine::new(cfg.theme.source.clone(), dark, cfg.theme.adjustments).target().clone()
    };
    let user = current_user();
    let is_demo = demo.is_some();
    let deadline = demo.as_ref().map(|run| run.deadline);
    let (auth, demo_cancel) = match &demo {
        Some(run) => {
            let cancel = DemoCancel::new();
            let cancel_for_worker = cancel.clone();
            let scan_mode = run.scan;
            let scan_delay = match scan_mode {
                Some(DemoScanMode::Scan) => run.timeout,
                _ => DEMO_SCAN_DELAY,
            };
            let worker = AuthWorker::new(move || -> Box<dyn Authenticator> {
                Box::new(DemoAuthenticator::with_scan(DEMO_AUTH_DELAY, scan_delay, scan_mode, Some(&cancel_for_worker)))
            });
            (worker, Some(cancel))
        }
        None => (AuthWorker::new(|| Box::new(PamAuthenticator::system())), None),
    };
    let animation_enabled = cfg.lock.biometric_animation
        || demo.as_ref().is_some_and(|r| r.scan.is_some() || r.biometric.is_some());
    let (default_modality, modality_locked) = resolve_initial_modality(&demo, minimal, animation_enabled);
    let typography = if minimal { mandara_config::TypographyConfig::default() } else { cfg.typography.clone() };
    let mut screen = LockScreen::new(
        is_demo,
        palette,
        // Typography → Lock screen fonts (else the display / UI fonts).
        Fonts {
            display: mandara_config::TypographyConfig::or(&typography.lock_clock_font, &typography.display_font).to_string(),
            ui: mandara_config::TypographyConfig::or(&typography.lock_font, &typography.ui_font).to_string(),
            arabic: typography.arabic_font.clone(),
            fallbacks: typography.fallback_fonts.clone(),
        },
        cfg.general.clock_24h,
        user,
        auth,
        None,
        deadline,
    );
    screen.default_modality = default_modality;
    screen.modality_locked = modality_locked;
    screen.scan.set_modality(default_modality);
    if let Some(run) = demo {
        screen.demo_scan = run.scan;
        screen.pending_demo_scan = run.scan;
        screen.demo_biometric_explicit = run.biometric.is_some();
        screen.demo_cancel = demo_cancel;
    }
    if let Ok(alpha) = std::env::var(SOFT_ALPHA_ENV)
        && let Ok(alpha) = alpha.parse::<f32>()
    {
        screen.set_soft_alpha(alpha);
    }
    if !minimal {
        screen.set_avatar(load_avatar(&screen.user, AVATAR_PX));
        let look = look::LockLook::from_config(cfg);
        let wallpaper = mandara_config::desktop::effective_wallpaper(cfg.wallpaper.path.as_ref(), &cfg.wallpaper.variants, None, dark)
            .map(|p| mandara_config::paths::expand_tilde(&p.to_string_lossy()));
        let background = look.background_image(wallpaper);
        screen.set_look(look, background);
    }
    screen
}

/// The app of a real lock. The lock request goes out first; the screen
/// itself is built when the compositor confirms the lock. Until then every
/// output shows plain black, so loading the config, fonts, avatar and
/// wallpaper (disk, a network home, a broken image) delays the look, never
/// the lock.
struct SessionLocker {
    /// The bare locker the supervisor falls back to (see [`MINIMAL_ENV`]).
    minimal: bool,
    /// Spawned by the shell's before-sleep hook (see [`BEFORE_SLEEP_ENV`]).
    before_sleep: bool,
    screen: Option<LockScreen>,
    /// The latest keyboard state, handed to the screen once it exists.
    keyboard: Option<KeyboardState>,
    /// The shell was told that a password unlocks (see [`grace::unlocking`]).
    unlocking: bool,
}

impl SessionLocker {
    fn new(minimal: bool, before_sleep: bool) -> Self {
        Self { minimal, before_sleep, screen: None, keyboard: None, unlocking: false }
    }
}

/// How long [`start_sleep_observer`] waits to be listening. The bus answers
/// within a few milliseconds; the limit keeps a bus that doesn't from holding
/// a suspend back.
const SLEEP_OBSERVER_WAIT: Duration = Duration::from_millis(300);

/// Starts observing logind/ConsoleKit `PrepareForSleep` signals on the shared
/// service runtime and wakes the lock event loop through a [`wake::WakeFd`].
/// Returns once it listens (or [`SLEEP_OBSERVER_WAIT`] passed), so the marker
/// written next can't let a suspend slip by unseen.
fn start_sleep_observer() -> (std::sync::mpsc::Receiver<SleepEvent>, Option<Arc<wake::WakeFd>>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let wake_fd = wake::WakeFd::new();
    let wake_for_cb = wake_fd.clone();
    let listening = mandara_services::sleep::observe_sleep(move |event| {
        let _ = tx.send(event);
        if let Some(waker) = &wake_for_cb {
            waker.wake();
        }
    });
    if listening.recv_timeout(SLEEP_OBSERVER_WAIT).is_err() {
        tracing::warn!("lock: not listening for suspend yet; the automatic unlock may miss the first one");
    }
    (rx, wake_fd)
}

impl LockApp for SessionLocker {
    fn locked(&mut self) {
        if self.screen.is_none() {
            let cfg = mandara_config::ConfigStore::open_default().map(|s| s.snapshot()).unwrap_or_default();
            // Start observing logind/ConsoleKit `PrepareForSleep` before
            // `write_marker()` releases any sleep inhibitor, so locks started
            // outside `lock_before_sleep()` (lid close, `loginctl lock-session`,
            // external idle daemons) do not miss a fast suspend while the look
            // loads. Only spawned when wake mode is active so `Off` / `OnEnter`
            // / `minimal` keep zero background worker threads.
            let sleep_observer = (!self.minimal && cfg.lock.biometric_trigger.allows_wake()).then(start_sleep_observer);
            // Next, the marker: the shell holds a suspend back until it exists,
            // and theme/wallpaper/avatar loading below must not delay it.
            write_marker();
            let mut screen = build_screen_with_config(None, self.minimal, &cfg);
            screen.grace = grace::Grace::from_env();
            if let Some((sleep_rx, wake_fd)) = sleep_observer {
                screen.attach_sleep_observer(sleep_rx, wake_fd);
                if self.before_sleep {
                    screen.wake.on_event(wake::WakeEvent::Suspend, Instant::now());
                }
            }
            if let Some(state) = &self.keyboard {
                screen.keyboard(state);
            }
            self.screen = Some(screen);
        } else {
            write_marker();
        }
        if let Some(screen) = &mut self.screen {
            screen.locked();
        }
    }

    fn key(&mut self, key: KeyInput) {
        if let Some(screen) = &mut self.screen {
            screen.key(key);
        }
    }

    fn pointer_activity(&mut self) {
        if let Some(screen) = &mut self.screen {
            screen.pointer_activity();
        }
    }

    fn display_power(&mut self, power: DisplayPower) {
        if let Some(screen) = &mut self.screen {
            screen.display_power(power);
        }
    }

    fn keyboard(&mut self, state: &KeyboardState) {
        self.keyboard = Some(state.clone());
        if let Some(screen) = &mut self.screen {
            screen.keyboard(state);
        }
    }

    fn wake_fd(&self) -> Option<BorrowedFd<'_>> {
        self.screen.as_ref().and_then(LockApp::wake_fd)
    }

    fn update(&mut self, now: Instant) -> AppControl {
        let Some(screen) = &mut self.screen else { return AppControl::Continue };
        let control = screen.update(now);
        // The password was right: from here on the shell can't stop it.
        if !self.unlocking && screen.phase == Phase::Unlocking && screen.unlocking_with.is_none() {
            self.unlocking = true;
            grace::unlocking();
        }
        control
    }

    fn needs_redraw(&self) -> bool {
        self.screen.as_ref().is_some_and(LockApp::needs_redraw)
    }

    fn surface_needs_redraw(&self, surface: &SurfaceInfo) -> bool {
        self.screen.as_ref().is_some_and(|screen| screen.surface_needs_redraw(surface))
    }

    fn draw(&mut self, surface: &SurfaceInfo, pixmap: &mut PixmapMut<'_>, now: Instant) {
        match &mut self.screen {
            Some(screen) => screen.draw(surface, pixmap, now),
            None => pixmap.fill(tiny_skia::Color::BLACK),
        }
    }

    fn draw_region(
        &mut self,
        surface: &SurfaceInfo,
        pixmap: &mut PixmapMut<'_>,
        now: Instant,
        repair: &DamageList,
    ) -> DamageList {
        match &mut self.screen {
            Some(screen) => screen.draw_region(surface, pixmap, now, repair),
            None => {
                pixmap.fill(tiny_skia::Color::BLACK);
                DamageList::full(pixmap.width(), pixmap.height())
            }
        }
    }

    fn drawn(&mut self) {
        if let Some(screen) = &mut self.screen {
            screen.drawn();
        }
    }

    fn next_wakeup(&self, now: Instant) -> Duration {
        self.screen.as_ref().map_or(LOAD_POLL, |screen| screen.next_wakeup(now))
    }
}

/// Records that the session is locked (see [`locked_marker`]).
fn write_marker() {
    let marker = locked_marker();
    if let Some(dir) = marker.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(marker, std::process::id().to_string());
}

/// How long a `mandara lock` asked for during an unlock waits for it to end,
/// so that it locks right after instead of being refused. The unlock's
/// animation takes a fraction of this.
const UNLOCK_WAIT: Duration = Duration::from_secs(5);

/// How often [`wait_for_unlock`] looks again: a frame or so of the animation.
const UNLOCK_POLL: Duration = Duration::from_millis(20);

/// Waits, up to [`UNLOCK_WAIT`], for the running locker to finish unlocking.
fn wait_for_unlock() {
    let deadline = Instant::now() + UNLOCK_WAIT;
    // Its marker is gone once the shell has asked for a lock after it: then
    // its claim names it.
    while adopt::marker_locker().or_else(grace::claimant).is_some() && Instant::now() < deadline {
        std::thread::sleep(UNLOCK_POLL);
    }
}

/// How long, after this shell's locker was refused, the locker that holds
/// the session instead gets to write its marker: it does so as the
/// compositor confirms its lock, about when the refusal arrives.
const WINNER_WAIT: Duration = Duration::from_secs(1);

/// Waits, up to [`WINNER_WAIT`], for the marker of the locker that took the
/// session when this shell's was refused, so that it is watched instead of
/// the session counting as unlocked.
fn wait_for_winner() {
    let deadline = Instant::now() + WINNER_WAIT;
    // A lock asked for meanwhile may have taken it over already (see
    // [`lock_with_grace`]), and removed its marker.
    while adopt::marker_holder().is_none() && !ADOPTED_LOCKER.load(Ordering::Relaxed) && Instant::now() < deadline {
        std::thread::sleep(UNLOCK_POLL);
    }
}

/// Exit code of a locker that failed while the session stayed locked.
pub const RELOCK_EXIT: i32 = 70;

// ─────────────────────────────── the user ───────────────────────────────

/// The locking user, through NSS (systemd-homed users are not in
/// `/etc/passwd`), else `$USER` and `$HOME`.
fn current_user() -> PasswdEntry {
    let uid = rustix::process::getuid().as_raw();
    mandara_services::accounts::passwd_entry(uid).unwrap_or_else(|| {
        let name = std::env::var("USER").unwrap_or_else(|_| uid.to_string());
        PasswdEntry { display: name.clone(), name, home: dirs::home_dir().unwrap_or_default() }
    })
}

/// Avatar candidates: AccountsService's `IconFile`, its icon directory,
/// then `~/.face` (same order as the greeter).
fn load_avatar(user: &PasswdEntry, size: u32) -> Option<Pixmap> {
    mandara_services::accounts::avatar_candidates(&user.name, Some(&user.home)).into_iter().find_map(|p| {
        let img = image::open(&p).ok()?;
        let side = img.width().min(img.height());
        let square = img.crop_imm((img.width() - side) / 2, (img.height() - side) / 2, side, side);
        let rgba = square.resize_exact(size, size, image::imageops::FilterType::Lanczos3).to_rgba8();
        paint::pixmap_from_rgba(size, size, rgba.as_raw())
    })
}

/// A decoded backdrop and, when asked for, the picture's leading colour
/// and how light its top half is (0–1).
type LoadedWallpaper = (Pixmap, Option<(Color, f32)>);

/// Longest side of the picture behind the lock screen (blurred, then
/// stretched).
const BACKDROP_EDGE: u32 = 480;

/// Decodes, shrinks and blurs the wallpaper (off the UI thread); with
/// `seed`, also picks its leading colour from the small copy (Material's
/// ranking, before the blur).
fn load_wallpaper(path: PathBuf, sigma: f32, seed: bool) -> std::sync::mpsc::Receiver<LoadedWallpaper> {
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new().name("mandara-lock-wallpaper".into()).spawn(move || {
        // A video wallpaper: its poster (first frame).
        let Ok(thumb) = crate::wallpaper::still(&path).and_then(|p| mandara_media::picture::thumbnail(&p, BACKDROP_EDGE).map_err(|e| e.to_string())) else { return };
        let lead = seed
            .then(|| {
                let lead = mandara_theme::material::extract_seeds_from_image(&thumb, 1).ok()?.first()?.color;
                Some((lead, mandara_theme::material::mean_luma(&thumb, material::LUMA_SHARE)))
            })
            .flatten();
        let small = thumb.into_rgba8();
        let blurred = if sigma > 0.0 { image::imageops::blur(&small, sigma) } else { small };
        if let Some(pm) = paint::pixmap_from_rgba(blurred.width(), blurred.height(), blurred.as_raw()) {
            let _ = tx.send((pm, lead));
        }
    });
    rx
}

fn initials(name: &str) -> String {
    name.split_whitespace().filter_map(|w| w.chars().next()).take(2).flat_map(char::to_uppercase).collect()
}

// ───────────────────────────── the screen ─────────────────────────────

#[derive(Clone, PartialEq)]
pub struct Fonts {
    pub display: String,
    pub ui: String,
    pub arabic: String,
    pub fallbacks: Vec<String>,
}

#[derive(Copy, Clone, PartialEq)]
struct BackgroundKey {
    size: (u32, u32),
    wallpaper_rev: u64,
    wallpaper_identity: Option<(usize, u32, u32)>,
    design: mandara_config::desktop::LockDesign,
    solid: bool,
    dim_bits: u32,
    vignette_bits: u32,
    extra_scrim_bits: u32,
    surface_dim: Color,
    primary: Color,
    tertiary: Color,
    accent_gradient_end: Color,
    primary_glow: Color,
}

struct BackgroundEntry {
    key: BackgroundKey,
    pixmap: Pixmap,
    last_used: u64,
}

fn pixmap_identity(pm: Option<&Pixmap>) -> Option<(usize, u32, u32)> {
    pm.map(|p| (p.data().as_ptr() as usize, p.width(), p.height()))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Checking,
    Unlocking,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum AttemptKind {
    Password,
    Passwordless,
}

#[derive(Clone, Debug, PartialEq)]
enum Note {
    Error(String),
    Info(String),
}

pub struct LockScreen {
    demo: bool,
    palette: MandaraPalette,
    fonts: Fonts,
    clock_24h: bool,
    user: PasswdEntry,
    avatar: Option<Pixmap>,
    avatar_rev: u64,
    wallpaper: Option<Pixmap>,
    wallpaper_rev: u64,
    wallpaper_rx: Option<std::sync::mpsc::Receiver<LoadedWallpaper>>,
    backgrounds: Vec<BackgroundEntry>,
    background_visits: u64,
    text: TextPainter,
    auth: AuthWorker,
    /// What is typed; [`Zeroizing`] wipes it when the screen goes away too.
    password: Zeroizing<String>,
    /// When each typed character arrived (symbol pop-in); also its count.
    typed: Vec<Instant>,
    /// Picks the symbols' shapes; renewed when a new entry starts.
    symbol_seed: u64,
    /// Deleted symbols fading out.
    fades: Fades,
    /// Right-to-left language: symbols start at the field's right.
    rtl: bool,
    /// Dots shown while checking (the password itself is gone already).
    checking_len: usize,
    /// When the running password check started (while `phase` is `Checking`).
    checking_since: Option<Instant>,
    spinner_elapsed: f32,
    /// Deadline after which an unanswered PAM prompt is abandoned unless a key
    /// press resets it (set while `active_prompt` is `Some` and `phase` is `Idle`).
    prompt_deadline: Option<Instant>,
    attempt_kind: Option<AttemptKind>,
    active_prompt: Option<PamPrompt>,
    phase: Phase,
    note: Option<Note>,
    keyboard: KeyboardState,
    clock: FrameClock,
    reveal: SpringValue<f32>,
    shake: SpringValue<f32>,
    exit: SpringValue<f32>,
    flash: SpringValue<f32>,
    /// The clock face as of the last frame ([`crate::widgets::clock::local_stamp`]).
    stamp: Option<i64>,
    dirty: bool,
    animating: bool,
    deadline: Option<Instant>,
    attempts: u32,
    /// Lock grace period (`idle.lock_grace_s`, automatic locks only): any
    /// input this soon after the lock is confirmed unlocks without a password.
    grace: Option<grace::Grace>,
    /// The grace the running unlock relies on, claimed when it completes.
    unlocking_with: Option<grace::Grace>,
    /// Configurable look (`[lock]`).
    look: look::LockLook,
    widgets: crate::backdrop::widgets::passive::Canvas,
    widgets_input_rev: u64,
    /// The Material You design's scalloped avatar: toward a circle (0 =
    /// scalloped) and its turn from keystrokes (radians).
    morph: SpringValue<f32>,
    spin: SpringValue<f32>,
    /// How light the wallpaper's top half is (Material You only): a light
    /// one gets a deeper scrim so the clock stays readable.
    wallpaper_luma: Option<f32>,
    /// Opacity of the software-brightness overlay captured when this locker
    /// started (`MANDARA_SOFT_BRIGHTNESS_ALPHA`).
    soft_alpha: f32,
    cached_battery: Option<(Instant, Option<(u8, bool)>)>,
    cached_clock: Option<cache::ClockTextCache>,
    output_scenes: Vec<cache::OutputSceneEntry>,
    scene_visits: u64,
    /// Wake-only safety guard: starts disarmed on lock, arms only after
    /// suspend or display-off, and fires at most once per wake.
    wake: wake::WakeGuard,
    /// Suspend/resume signals from [`mandara_services::sleep::observe_sleep`]
    /// (only attached in real locks when `biometric_trigger == OnWake`).
    sleep_rx: Option<std::sync::mpsc::Receiver<SleepEvent>>,
    /// Eventfd paired with `sleep_rx` so `PrepareForSleep` wakes the Wayland
    /// `poll` loop immediately without idle polling.
    wake_fd: Option<Arc<wake::WakeFd>>,
    scan: scan::ScanIndicator,
    default_modality: ScanModality,
    modality_locked: bool,
    saw_pam_message: bool,
    saw_pam_error: bool,
    demo_scan: Option<DemoScanMode>,
    pending_demo_scan: Option<DemoScanMode>,
    demo_biometric_explicit: bool,
    demo_cancel: Option<DemoCancel>,
}

impl Drop for LockScreen {
    fn drop(&mut self) {
        if let Some(cancel) = &self.demo_cancel {
            cancel.cancel();
        }
    }
}

fn is_multistep_challenge_prompt(prompt: &PamPrompt) -> bool {
    if !prompt.secret {
        return true;
    }
    const CHALLENGE_SUBSTRS: &[&str] = &["smartcard", "yubikey", "fido"];
    const CHALLENGE_PHRASES: &[&str] = &[
        "pin",
        "otp",
        "code",
        "passcode",
        "token",
        "challenge",
        "smart card",
    ];
    CHALLENGE_SUBSTRS
        .iter()
        .any(|needle| scan::contains_ascii_substr(&prompt.message, needle))
        || CHALLENGE_PHRASES
            .iter()
            .any(|needle| scan::contains_ascii_phrase(&prompt.message, needle))
}

/// Size of the line under the clock, the room between its parts and what it
/// keeps free beside it (logical px).
const INFO_TEXT: f32 = 14.0;
const INFO_GAP: f32 = 28.0;
const INFO_MARGIN: f32 = 24.0;

/// The parts of the line under the clock from left to right, each with its
/// width (`pad` included), `gap` apart. A track's title that would leave
/// `room` ends in "…".
fn info_parts(text: &mut TextPainter, look: &look::LockLook, rtl: bool, font: &Font<'_>, room: f32, pad: f32, gap: f32) -> smallvec::SmallVec<[(String, f32); 3]> {
    let mut parts = look.info_parts();
    let gaps = (pad + gap) * parts.len() as f32 - gap;
    let others: f32 = parts.iter().filter(|(_, track)| !track).map(|(part, _)| text.measure(part, font).0).sum();
    if rtl {
        parts.reverse();
    }
    parts
        .into_iter()
        .map(|(part, track)| {
            let part = if track { text.shortened(part, font, room - gaps - others) } else { part };
            let width = text.measure(&part, font).0 + pad;
            (part, width)
        })
        .collect()
}

impl LockScreen {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        demo: bool,
        palette: MandaraPalette,
        fonts: Fonts,
        clock_24h: bool,
        user: PasswdEntry,
        auth: AuthWorker,
        wallpaper: Option<PathBuf>,
        deadline: Option<Instant>,
    ) -> Self {
        let mut reveal = SpringValue::new(0.0, REVEAL);
        reveal.set_target(1.0);
        let mut flash = SpringValue::new(0.0, SpringConfig::critical(90.0));
        let mut text = TextPainter::new();
        text.set_fallbacks(&fonts.arabic, &fonts.fallbacks);
        flash.set_target(0.0);
        Self {
            demo,
            palette,
            fonts,
            clock_24h,
            avatar: None,
            avatar_rev: 0,
            wallpaper: None,
            wallpaper_rev: 0,
            wallpaper_rx: wallpaper.filter(|p| p.is_file()).map(|p| load_wallpaper(p, look::LockLook::default().blur_sigma(), false)),
            look: look::LockLook::default(),
            widgets: Default::default(),
            widgets_input_rev: 0,
            backgrounds: Vec::new(),
            background_visits: 0,
            text,
            auth,
            password: Zeroizing::new(String::with_capacity(MAX_PASSWORD)),
            typed: Vec::new(),
            symbol_seed: symbols::seed_from_clock(),
            fades: Fades::default(),
            rtl: mandara_i18n::language().is_rtl(),
            checking_len: 0,
            checking_since: None,
            spinner_elapsed: 0.0,
            prompt_deadline: None,
            attempt_kind: None,
            active_prompt: None,
            phase: Phase::Idle,
            note: None,
            keyboard: KeyboardState::default(),
            clock: FrameClock::new(),
            reveal,
            shake: SpringValue::new(0.0, SHAKE),
            exit: SpringValue::new(0.0, EXIT),
            flash,
            stamp: None,
            dirty: true,
            animating: true,
            deadline,
            attempts: 0,
            grace: None,
            unlocking_with: None,
            user,
            morph: SpringValue::new(0.0, material::spring(crate::components::motion::Feel::DefaultSpatial)),
            spin: SpringValue::new(0.0, material::spring(crate::components::motion::Feel::FastSpatial)),
            wallpaper_luma: None,
            soft_alpha: 0.0,
            cached_battery: None,
            cached_clock: None,
            output_scenes: Vec::new(),
            scene_visits: 0,
            wake: wake::WakeGuard::new(),
            sleep_rx: None,
            wake_fd: None,
            scan: scan::ScanIndicator::new(),
            default_modality: ScanModality::Generic,
            modality_locked: false,
            saw_pam_message: false,
            saw_pam_error: false,
            demo_scan: None,
            pending_demo_scan: None,
            demo_biometric_explicit: false,
            demo_cancel: None,
        }
    }

    fn set_wallpaper(&mut self, wallpaper: Option<Pixmap>) {
        self.wallpaper = wallpaper;
        self.wallpaper_rev = self.wallpaper_rev.wrapping_add(1);
        self.backgrounds.clear();
    }

    fn set_avatar(&mut self, avatar: Option<Pixmap>) {
        self.avatar = avatar;
        self.avatar_rev = self.avatar_rev.wrapping_add(1);
    }

    fn is_settled(&self) -> bool {
        !self.reveal.is_animating()
            && !self.exit.is_animating()
            && self.reveal.value() == 1.0
            && self.exit.value() == 0.0
    }

    fn is_idle_at_rest(&self) -> bool {
        !self.animating
            && self.phase == Phase::Idle
            && self.password.is_empty()
            && self.active_prompt.is_none()
            && self.note.is_none()
            && !self.scan.is_pill_visible()
    }

    fn demo_biometric_preview(&self) -> bool {
        self.demo && (self.demo_scan.is_some() || self.demo_biometric_explicit)
    }

    fn biometric_animation_enabled(&self) -> bool {
        self.look.cfg.biometric_animation || self.demo_biometric_preview()
    }

    pub(super) fn is_biometric_scanning(&self) -> bool {
        self.phase == Phase::Checking
            && self.attempt_kind == Some(AttemptKind::Passwordless)
            && self.scan.state() == scan::ScanState::Scanning
    }

    pub(super) fn checking_label(&self) -> &'static str {
        if self.attempt_kind == Some(AttemptKind::Passwordless) {
            t("Verifying…")
        } else {
            t("Checking…")
        }
    }

    fn skips_auth_timeout(&self) -> bool {
        self.demo && self.demo_scan == Some(DemoScanMode::Scan) && self.attempt_kind == Some(AttemptKind::Passwordless)
    }

    fn battery_status(&mut self, now: Instant) -> Option<(u8, bool)> {
        if !self.look.cfg.show_battery {
            return None;
        }
        if let Some((at, value)) = self.cached_battery
            && now.saturating_duration_since(at) < BATTERY_REFRESH
        {
            return value;
        }
        let value = look::battery();
        self.cached_battery = Some((now, value));
        value
    }

    fn clock_text_matches_current(&self, cached: &cache::ClockTextCache) -> bool {
        self.stamp == Some(cached.stamp)
            && cached.clock_24h == self.clock_24h
            && cached.custom_time == self.look.custom_time
            && cached.show_date == self.look.cfg.show_date
            && cached.lang == mandara_i18n::language()
            && cached.time_pattern == self.look.time_pattern
            && cached.date_pattern == self.look.date_pattern
    }

    fn ensure_clock_text(&mut self) {
        if self.cached_clock.as_ref().is_some_and(|cached| self.clock_text_matches_current(cached)) {
            return;
        }
        use chrono::Timelike as _;
        let local = chrono::Local::now();
        let stamp = crate::widgets::clock::local_stamp(&local, self.ticks_seconds());
        self.stamp = Some(stamp);
        let time_text = crate::widgets::clock::format_with(&local, &self.look.time_pattern, LOCK_TIME_FALLBACK);
        let ampm = if self.look.custom_time || self.clock_24h {
            None
        } else {
            let (pm, _) = local.hour12();
            Some(if pm { "PM".into() } else { "AM".into() })
        };
        let date_text = self.look.cfg.show_date.then(|| match &self.look.date_pattern {
            Some(pattern) => crate::widgets::clock::format_with(&local, pattern, t("%A, %-d %B")),
            None => crate::widgets::clock::localized(&local, t("%A, %-d %B")),
        });
        self.cached_clock = Some(cache::ClockTextCache {
            stamp,
            time_pattern: self.look.time_pattern.clone(),
            date_pattern: self.look.date_pattern.clone(),
            clock_24h: self.clock_24h,
            custom_time: self.look.custom_time,
            show_date: self.look.cfg.show_date,
            lang: mandara_i18n::language(),
            time_text,
            ampm,
            date_text,
        });
    }

    fn static_scene_meta(
        &self,
        info: &SurfaceInfo,
        (width, height): (u32, u32),
        focused: bool,
        blank: bool,
        battery: Option<(u8, bool)>,
    ) -> cache::StaticSceneMeta {
        cache::StaticSceneMeta {
            width,
            height,
            logical_width: info.width,
            logical_height: info.height,
            scale_bits: info.scale.to_bits(),
            focused,
            blank,
            demo: self.demo,
            rtl: self.rtl,
            clock_24h: self.clock_24h,
            lang: mandara_i18n::language(),
            wallpaper_rev: self.wallpaper_rev,
            wallpaper_identity: pixmap_identity(self.wallpaper.as_ref()),
            wallpaper_luma_bits: self.wallpaper_luma.map(f32::to_bits),
            avatar_rev: if focused { self.avatar_rev } else { 0 },
            avatar_identity: focused.then(|| pixmap_identity(self.avatar.as_ref())).flatten(),
            widgets_rev: self.widgets.revision_for((width, height)),
            battery,
        }
    }

    fn store_output_scene(&mut self, info: &SurfaceInfo, scene: cache::OutputScene) {
        if let Some(entry) = self.output_scenes.iter_mut().find(|e| e.matches_surface(info)) {
            entry.scene = scene;
            return;
        }
        if self.output_scenes.len() >= cache::MAX_OUTPUT_SCENES
            && let Some((oldest_idx, _)) = self.output_scenes.iter().enumerate().min_by_key(|(_, e)| e.scene.last_used)
        {
            self.output_scenes.swap_remove(oldest_idx);
        }
        self.output_scenes.push(cache::OutputSceneEntry {
            output: info.output.clone(),
            scene,
        });
    }

    /// Connects a background `PrepareForSleep` receiver and optional wake fd
    /// (only used when `biometric_trigger == OnWake`).
    fn attach_sleep_observer(&mut self, rx: std::sync::mpsc::Receiver<SleepEvent>, wake_fd: Option<Arc<wake::WakeFd>>) {
        self.sleep_rx = Some(rx);
        self.wake_fd = wake_fd;
    }

    /// Feeds one wake-related transition through [`wake::WakeGuard`] and
    /// starts a passwordless check only when `OnWake` is active, the guard
    /// permits a wake scan, and the user is not already typing or answering
    /// an active PAM prompt.
    fn on_wake_event(&mut self, event: wake::WakeEvent, now: Instant) {
        if self.demo || !self.look.cfg.biometric_trigger.allows_wake() {
            return;
        }
        if !self.wake.on_event(event, now) {
            return;
        }
        // Typing always wins: never interrupt an in-progress typed password,
        // an active PAM prompt, an ongoing check, an unlocking screen, or an
        // active grace window.
        if self.phase != Phase::Idle
            || self.active_prompt.is_some()
            || !self.password.is_empty()
            || self.grace.as_ref().is_some_and(grace::Grace::holds)
        {
            return;
        }
        self.start_passwordless();
    }

    /// The shell passes the current software-brightness alpha when it spawns
    /// the locker; brightness can't normally change while the screen is locked.
    pub fn set_soft_alpha(&mut self, alpha: f32) {
        let clamped = if alpha.is_nan() { 0.0 } else { alpha.clamp(0.0, 1.0) };
        if clamped.to_bits() != self.soft_alpha.to_bits() {
            self.soft_alpha = clamped;
            self.dirty = true;
        }
    }

    /// Applies the configured look and starts loading its background.
    pub fn set_look(&mut self, look: look::LockLook, background: Option<PathBuf>) {
        if let Some(tokens) = look.cfg.design.tokens()
            && let Some(theme) = mandara_theme::catalog::find(tokens.preset)
        {
            self.palette = theme.palette(!tokens.light);
            if let Ok(accent) = Color::from_hex(tokens.accent) {
                self.palette.primary = accent;
                self.palette.rederive_accents();
            }
            if look.cfg.design == mandara_config::desktop::LockDesign::Meridian {
                // Its small text sits on the wallpaper, not on a card: the
                // quiet ink of a card would fade into it.
                self.palette.on_surface_variant = self.palette.on_surface;
            }
        }
        let seed = look.cfg.design == mandara_config::desktop::LockDesign::MaterialYou;
        self.wallpaper_rx = background.filter(|p| p.is_file()).map(|p| load_wallpaper(p, look.blur_sigma(), seed));
        self.set_wallpaper(None);
        self.clock_24h = look.clock_24h;
        self.look = look;
        self.widgets_input_rev = self.widgets_input_rev.wrapping_add(1);
        self.dirty = true;
    }

    fn reject(&mut self, note: Note) {
        self.reject_with_shake(note, WRONG_PASSWORD_SHAKE);
    }

    fn reject_with_shake(&mut self, note: Note, shake_velocity: f32) {
        if !self.look.reduced_motion {
            self.shake.add_velocity([shake_velocity, 0.0, 0.0, 0.0]);
        }
        self.flash.snap_to(1.0);
        self.flash.set_target(0.0);
        self.note = Some(note);
        self.dirty = true;
    }

    fn biometric_miss(&mut self, now: Instant) {
        self.scan.miss(now, self.look.reduced_motion);
        if !self.look.reduced_motion {
            self.shake.add_velocity([scan::BIOMETRIC_MISS_SHAKE, 0.0, 0.0, 0.0]);
        }
        self.flash.snap_to(1.0);
        self.flash.set_target(0.0);
        self.dirty = true;
    }

    fn clear_password(&mut self) {
        // The whole buffer, spare capacity (backspaced characters) included.
        self.password.zeroize();
        self.typed.clear();
        self.fades.clear();
    }

    /// Pops and fades play unless motion is reduced.
    fn animate_symbols(&self) -> bool {
        !self.look.reduced_motion
    }

    fn submit(&mut self) {
        if let Some(prompt) = self.active_prompt.clone() {
            if prompt.secret && self.password.is_empty() {
                self.reject(Note::Info(t("Type your password").into()));
                return;
            }
            let shown = self.typed.len();
            // The typed buffer itself goes to the worker (wiped there), without
            // a copy; a fresh one with room takes its place, so typing never
            // reallocates (and strands) secret bytes.
            let answer = std::mem::take(&mut self.password);
            self.password.reserve(MAX_PASSWORD);
            self.clear_password();
            match self.auth.respond(answer) {
                Ok(()) => {
                    self.scan.cancel(self.look.reduced_motion);
                    self.attempt_kind = Some(AttemptKind::Password);
                    self.saw_pam_message = false;
                    self.saw_pam_error = false;
                    self.checking_len = shown;
                    self.checking_since = Some(Instant::now());
                    self.spinner_elapsed = 0.0;
                    self.prompt_deadline = None;
                    self.phase = Phase::Checking;
                    self.note = None;
                    self.dirty = true;
                }
                Err(err) => {
                    tracing::error!("lock screen: sending the authentication response failed: {err}");
                    self.abandon_attempt(Some(Note::Error(t("The password check failed — try again").into())));
                }
            }
            return;
        }
        if self.password.is_empty() {
            if self.look.cfg.biometric_trigger.allows_enter() || self.demo_biometric_preview() {
                self.start_passwordless();
            } else {
                self.reject(Note::Info(t("Type your password").into()));
            }
            return;
        }
        let shown = self.typed.len();
        // The typed buffer itself goes to the worker (wiped there), without
        // a copy; a fresh one with room takes its place, so typing never
        // reallocates (and strands) secret bytes.
        let password = std::mem::take(&mut self.password);
        self.password.reserve(MAX_PASSWORD);
        self.clear_password();
        match self.auth.submit(&self.user.name, password) {
            Ok(()) => {
                self.scan.cancel(self.look.reduced_motion);
                self.attempt_kind = Some(AttemptKind::Password);
                self.saw_pam_message = false;
                self.saw_pam_error = false;
                self.checking_len = shown;
                self.checking_since = Some(Instant::now());
                self.spinner_elapsed = 0.0;
                self.prompt_deadline = None;
                self.phase = Phase::Checking;
                self.note = None;
                self.attempts += 1;
                self.dirty = true;
            }
            Err(err) => {
                tracing::error!("lock screen: starting the password check failed: {err}");
                self.reject(Note::Error(t("The password check failed — try again").into()));
            }
        }
    }

    /// Starts a passwordless PAM check (fingerprint, face, security key, etc.)
    /// when idle with no active follow-up prompt.
    pub(super) fn start_passwordless(&mut self) {
        if self.phase != Phase::Idle || self.active_prompt.is_some() {
            return;
        }
        self.clear_password();
        match self.auth.start_passwordless(&self.user.name) {
            Ok(()) => {
                self.attempt_kind = Some(AttemptKind::Passwordless);
                self.saw_pam_message = false;
                self.saw_pam_error = false;
                self.checking_len = 0;
                self.checking_since = Some(Instant::now());
                self.spinner_elapsed = 0.0;
                self.prompt_deadline = None;
                self.phase = Phase::Checking;
                self.note = None;
                self.attempts += 1;
                if self.biometric_animation_enabled() {
                    self.scan.begin_scan(self.default_modality, self.look.reduced_motion);
                }
                self.dirty = true;
            }
            Err(err) => {
                tracing::error!("lock screen: starting passwordless authentication failed: {err}");
                self.reject(Note::Error(t("The password check failed — try again").into()));
            }
        }
    }

    /// Gives up on the running authentication attempt (cancelled, timed out
    /// or its worker died) and returns to the password field. The next attempt
    /// gets a fresh worker; `note` says why, if the user should be told.
    fn abandon_attempt(&mut self, note: Option<Note>) {
        if let Some(cancel) = &self.demo_cancel {
            cancel.cancel();
        }
        self.auth.abandon();
        self.scan.cancel(self.look.reduced_motion);
        self.clear_password();
        self.phase = Phase::Idle;
        self.spinner_elapsed = 0.0;
        self.attempt_kind = None;
        self.saw_pam_message = false;
        self.saw_pam_error = false;
        self.active_prompt = None;
        self.checking_since = None;
        self.prompt_deadline = None;
        self.checking_len = 0;
        match note {
            Some(note) => self.reject(note),
            None => {
                self.note = None;
                self.dirty = true;
            }
        }
    }

    /// Where the running authentication attempt stands at `now`: drains live
    /// messages and prompts, takes its final answer, or gives up when its
    /// worker ended, a check ran past [`AUTH_TIMEOUT`], or an unanswered
    /// prompt sat idle past [`PROMPT_IDLE_TIMEOUT`].
    fn poll_attempt(&mut self, now: Instant) {
        loop {
            match self.auth.poll() {
                AuthPoll::Event(AuthEvent::Message { text, is_error }) => {
                    self.saw_pam_message = true;
                    if is_error {
                        self.saw_pam_error = true;
                    } else if self.scan.state() == scan::ScanState::Scanning
                        && !self.modality_locked
                        && let Some(detected) = scan::infer_modality_from_message(&text)
                    {
                        self.scan.set_modality(detected);
                    }
                    self.note = Some(if is_error { Note::Error(text) } else { Note::Info(text) });
                    self.dirty = true;
                }
                AuthPoll::Event(AuthEvent::Prompt(prompt)) => {
                    let was_passwordless = self.attempt_kind == Some(AttemptKind::Passwordless);
                    let elapsed_enough = self
                        .checking_since
                        .is_some_and(|since| now.saturating_duration_since(since) >= BIOMETRIC_MISS_MIN_ELAPSED);
                    let had_biometric_activity = self.saw_pam_error || self.saw_pam_message || elapsed_enough;
                    let is_challenge = is_multistep_challenge_prompt(&prompt);
                    self.attempt_kind = None;
                    self.saw_pam_message = false;
                    self.saw_pam_error = false;
                    self.phase = Phase::Idle;
                    self.checking_since = None;
                    self.spinner_elapsed = 0.0;
                    self.checking_len = 0;
                    self.clear_password();
                    self.active_prompt = Some(prompt);
                    self.prompt_deadline = Some(now + PROMPT_IDLE_TIMEOUT);
                    if self.biometric_animation_enabled()
                        && was_passwordless
                        && !is_challenge
                        && had_biometric_activity
                    {
                        self.biometric_miss(now);
                    } else {
                        if was_passwordless {
                            self.scan.cancel(self.look.reduced_motion);
                        }
                        self.dirty = true;
                    }
                    break;
                }
                AuthPoll::Event(AuthEvent::Done(result)) => {
                    self.checking_since = None;
                    self.prompt_deadline = None;
                    self.finish_attempt(result, now);
                    self.dirty = true;
                    break;
                }
                AuthPoll::Lost => {
                    tracing::error!("lock screen: the password check worker ended without an answer");
                    self.abandon_attempt(Some(Note::Error(t("The password check failed — try again").into())));
                    break;
                }
                AuthPoll::Pending => {
                    if self.phase == Phase::Checking
                        && !self.skips_auth_timeout()
                        && self.checking_since.is_some_and(|since| now.saturating_duration_since(since) >= AUTH_TIMEOUT)
                    {
                        tracing::warn!("lock screen: the password check took longer than {AUTH_TIMEOUT:?}; giving up on it");
                        self.abandon_attempt(Some(Note::Error(t("The password check took too long — try again").into())));
                    } else if self.phase == Phase::Idle && self.prompt_deadline.is_some_and(|deadline| now >= deadline) {
                        tracing::info!("lock screen: PAM prompt timed out after {PROMPT_IDLE_TIMEOUT:?} without input");
                        self.abandon_attempt(None);
                    }
                    break;
                }
            }
        }
    }

    fn finish_attempt(&mut self, result: AuthResult, now: Instant) {
        let was_passwordless = self.attempt_kind == Some(AttemptKind::Passwordless);
        self.attempt_kind = None;
        self.saw_pam_message = false;
        self.saw_pam_error = false;
        self.active_prompt = None;
        self.prompt_deadline = None;
        self.spinner_elapsed = 0.0;
        self.clear_password();
        if result.ok {
            self.phase = Phase::Unlocking;
            self.note = None;
            if was_passwordless && self.biometric_animation_enabled() {
                self.scan.succeed(now, self.look.reduced_motion);
                if self.scan.hold_deadline().is_none() {
                    self.exit.set_target(1.0);
                }
            } else {
                self.scan.cancel(self.look.reduced_motion);
                self.exit.set_target(1.0);
            }
            return;
        }
        self.phase = Phase::Idle;
        self.checking_len = 0;
        // A module's own message (e.g. pam_faillock's lockout notice) says
        // more than the generic reason.
        let text = result
            .messages
            .iter()
            .rev()
            .find(|(_, error)| *error)
            .map(|(m, _)| m.clone())
            .or(result.error)
            .unwrap_or_else(|| {
                if was_passwordless {
                    t("Couldn't verify. Enter your password.").into()
                } else {
                    t("Wrong password").into()
                }
            });
        if was_passwordless && self.biometric_animation_enabled() {
            self.scan.miss(now, self.look.reduced_motion);
            self.reject_with_shake(Note::Error(text), scan::BIOMETRIC_MISS_SHAKE);
        } else {
            self.scan.cancel(self.look.reduced_motion);
            self.reject(Note::Error(text));
        }
    }

    #[cfg(test)]
    pub(super) fn field_prompt(&self) -> &str {
        resolve_field_prompt(self.active_prompt.as_ref(), &self.look)
    }

    pub(super) fn is_secret_input(&self) -> bool {
        self.active_prompt.as_ref().is_none_or(|prompt| prompt.secret)
    }

    /// The pattern the clock is drawn with (the fallback when the
    /// configured one is invalid).
    fn clock_pattern(&self) -> &str {
        if crate::widgets::clock::valid_pattern(&self.look.time_pattern) { &self.look.time_pattern } else { LOCK_TIME_FALLBACK }
    }

    /// Whether something on screen changes every second (the clock's
    /// pattern or a clock widget shows seconds); else the face changes once
    /// a minute, and the idle screen only wakes (and repaints) that often.
    fn ticks_seconds(&self) -> bool {
        crate::widgets::clock::shows_seconds(self.clock_pattern()) || crate::backdrop::widgets::passive::ticks_seconds(&self.look.cfg.widgets)
    }

    /// The scrimmed, blurred wallpaper (or palette glow field) for one
    /// surface size, with anti-banding grain. Cached per size.
    fn background(&mut self, w: u32, h: u32) -> &Pixmap {
        let palette = &self.palette;
        let solid = self.look.cfg.background == mandara_config::desktop::LockBackground::Color;
        let design = self.look.cfg.design;
        let dim = self.look.cfg.dim.clamp(0.0, 1.0);
        let vignette = self.look.cfg.vignette();
        let extra = material::extra_scrim(
            self.wallpaper_luma
                .filter(|_| design == mandara_config::desktop::LockDesign::MaterialYou),
        );
        let key = BackgroundKey {
            size: (w, h),
            wallpaper_rev: self.wallpaper_rev,
            wallpaper_identity: pixmap_identity(self.wallpaper.as_ref()),
            design,
            solid,
            dim_bits: dim.to_bits(),
            vignette_bits: vignette.to_bits(),
            extra_scrim_bits: extra.to_bits(),
            surface_dim: palette.surface_dim,
            primary: palette.primary,
            tertiary: palette.tertiary,
            accent_gradient_end: palette.accent_gradient_end,
            primary_glow: palette.primary_glow,
        };
        self.background_visits = self.background_visits.wrapping_add(1);
        let visit = self.background_visits;
        if let Some(idx) = self.backgrounds.iter().position(|e| e.key == key) {
            self.backgrounds[idx].last_used = visit;
            return &self.backgrounds[idx].pixmap;
        }
        let backdrop = design
            .tokens()
            .and_then(|tokens| Color::from_hex(tokens.backdrop).ok())
            .unwrap_or(palette.surface_dim);
        // Sizes are clamped to ≥ 1 px, for which `Pixmap::new` cannot fail.
        let mut pm = Pixmap::new(w.max(1), h.max(1)).expect("non-empty surface");
        let (fw, fh) = (w as f32, h as f32);
        {
            let mut m = pm.as_mut();
            m.fill(paint::skia(backdrop, 1.0));
            match &self.wallpaper {
                Some(img) => paint::image_cover(&mut m, img),
                None if solid => {}
                None => {
                    paint::glow(&mut m, fw * 0.18, fh * 0.22, fw * 0.62, paint::skia(palette.primary, 0.34));
                    paint::glow(&mut m, fw * 0.88, fh * 0.82, fw * 0.55, paint::skia(palette.tertiary, 0.28));
                    paint::glow(&mut m, fw * 0.62, fh * 0.05, fw * 0.42, paint::skia(palette.accent_gradient_end, 0.22));
                }
            }
            // Scrim: keeps text legible on any wallpaper, deeper toward
            // the pill.
            // `lock.dim` sets the scrim (default 0.35 → the original 0.34 → 0.66 ramp).
            let scrim = paint::linear(
                (0.0, 0.0),
                (0.0, fh),
                paint::skia(palette.surface_dim, dim * SCRIM_TOP),
                paint::skia(palette.surface_dim, (dim * SCRIM_BOTTOM).min(1.0)),
            );
            if let Some(rect) = tiny_skia::Rect::from_xywh(0.0, 0.0, fw, fh) {
                m.fill_rect(rect, &scrim, tiny_skia::Transform::identity(), None);
                if extra > 0.0 {
                    m.fill_rect(rect, &paint::solid(palette.surface_dim, extra), tiny_skia::Transform::identity(), None);
                }
                if vignette > 0.001
                    && let Some(shader) = tiny_skia::RadialGradient::new(
                        tiny_skia::Point::from_xy(0.0, 0.0),
                        tiny_skia::Point::from_xy(0.0, 0.0),
                        1.0,
                        vec![
                            tiny_skia::GradientStop::new(0.0, tiny_skia::Color::TRANSPARENT),
                            tiny_skia::GradientStop::new(0.45, tiny_skia::Color::TRANSPARENT),
                            tiny_skia::GradientStop::new(1.0, paint::skia(Color::hex("#000000"), vignette * 0.72)),
                        ],
                        tiny_skia::SpreadMode::Pad,
                        tiny_skia::Transform::from_row(fw * 0.56, 0.0, 0.0, fh * 0.56, fw / 2.0, fh / 2.0),
                    )
                {
                    let vp = tiny_skia::Paint { shader, ..Default::default() };
                    m.fill_rect(rect, &vp, tiny_skia::Transform::identity(), None);
                }
            }
            if design == mandara_config::desktop::LockDesign::Meridian {
                let wash = material::paper_wash(&pm, palette.surface_dim);
                if wash > 0.0 {
                    pm.fill_rect(
                        tiny_skia::Rect::from_xywh(0.0, 0.0, fw, fh).expect("a sized surface"),
                        &paint::solid(palette.surface_dim, wash),
                        tiny_skia::Transform::identity(),
                        None,
                    );
                }
            }
            let mut m = pm.as_mut();
            // A faint primary bloom behind the clock.
            paint::glow(&mut m, fw * 0.5, fh * 0.26, fw.min(fh) * 0.55, paint::skia(palette.primary_glow, 0.10));
            paint::grain(&mut m, 0.015);
        }
        if self.backgrounds.len() >= MAX_BACKGROUNDS
            && let Some((oldest_idx, _)) = self.backgrounds.iter().enumerate().min_by_key(|(_, e)| e.last_used)
        {
            self.backgrounds.swap_remove(oldest_idx);
        }
        self.backgrounds.push(BackgroundEntry { key, pixmap: pm, last_used: visit });
        &self.backgrounds.last().expect("background pushed").pixmap
    }

    /// Inside the grace window: any input unlocks (no password). Returns
    /// whether it did.
    fn in_grace(&mut self) -> bool {
        let inside = self.phase == Phase::Idle && self.active_prompt.is_none() && self.grace.as_ref().is_some_and(grace::Grace::holds);
        if inside {
            self.unlocking_with = self.grace.take();
            self.finish_attempt(AuthResult { ok: true, error: None, messages: Vec::new() }, Instant::now());
            self.dirty = true;
        }
        inside
    }

    fn dots_visible(&self) -> usize {
        if self.phase == Phase::Checking || self.phase == Phase::Unlocking { self.checking_len } else { self.typed.len() }
    }
}

impl LockApp for LockScreen {
    fn key(&mut self, key: KeyInput) {
        // Esc leaves an attempt that will not finish; typing during a
        // passwordless check cancels it and starts a password instead. Other
        // keys wait for the check's answer.
        if self.phase == Phase::Checking {
            if key.keysym == keys::ESCAPE {
                if self.demo {
                    self.deadline = Some(Instant::now());
                } else {
                    self.abandon_attempt(None);
                }
                return;
            }
            let printable_interrupt = self.attempt_kind == Some(AttemptKind::Passwordless)
                && !key.ctrl
                && !key.alt
                && !matches!(key.keysym, keys::RETURN | keys::KP_ENTER | keys::BACKSPACE)
                && key.utf8.chars().any(|c| !c.is_control());
            if printable_interrupt {
                self.abandon_attempt(None);
            } else {
                return;
            }
        }
        if self.phase != Phase::Idle {
            return;
        }
        if self.in_grace() {
            return;
        }
        if self.active_prompt.is_some() {
            let now = Instant::now();
            // Keys can arrive before the update that notices the deadline: a
            // prompt that ran out is over, and a key doesn't bring it back.
            if self.prompt_deadline.is_some_and(|deadline| now >= deadline) {
                self.abandon_attempt(None);
                return;
            }
            self.prompt_deadline = Some(now + PROMPT_IDLE_TIMEOUT);
        }
        self.dirty = true;
        match key.keysym {
            keys::ESCAPE => {
                if self.demo {
                    self.deadline = Some(Instant::now());
                } else if self.active_prompt.is_some() {
                    self.abandon_attempt(None);
                } else {
                    self.clear_password();
                    self.note = None;
                    self.scan.cancel(self.look.reduced_motion);
                }
            }
            keys::RETURN | keys::KP_ENTER => self.submit(),
            keys::BACKSPACE => {
                if key.ctrl {
                    self.clear_password();
                } else if self.password.pop().is_some() {
                    self.typed.pop();
                    if self.is_secret_input() {
                        self.fades.push(self.typed.len(), Instant::now());
                    }
                }
            }
            _ if key.ctrl && key.utf8 == "\u{15}" || key.ctrl && key.utf8.eq_ignore_ascii_case("u") => self.clear_password(),
            _ if key.ctrl || key.alt => {}
            _ => {
                let printable: String = key.utf8.chars().filter(|c| !c.is_control()).collect();
                if !printable.is_empty() && self.scan.is_active() {
                    self.scan.cancel(self.look.reduced_motion);
                }
                for c in printable.chars() {
                    if self.password.len() + c.len_utf8() > MAX_PASSWORD {
                        break;
                    }
                    self.password.push(c);
                    if self.typed.is_empty() {
                        // A new entry: a new sequence of shapes.
                        self.symbol_seed = symbols::next_seed(self.symbol_seed);
                    }
                    self.fades.typed(self.typed.len());
                    self.typed.push(Instant::now());
                    if self.look.cfg.design == mandara_config::desktop::LockDesign::MaterialYou {
                        let turn = self.spin.target() + material::SPIN_PER_KEY;
                        self.spin.set_target(turn);
                    }
                    if matches!(self.note, Some(Note::Info(_))) {
                        self.note = None;
                    }
                }
            }
        }
    }

    fn locked(&mut self) {
        if let Some(grace) = &mut self.grace {
            grace.start();
        }
        if self.demo && self.pending_demo_scan.take().is_some() {
            self.start_passwordless();
        }
    }

    fn pointer_activity(&mut self) {
        self.in_grace();
    }

    fn display_power(&mut self, power: DisplayPower) {
        let event = match power {
            DisplayPower::Off => wake::WakeEvent::DisplayOff,
            DisplayPower::On => wake::WakeEvent::DisplayOn,
        };
        self.on_wake_event(event, Instant::now());
    }

    fn keyboard(&mut self, state: &KeyboardState) {
        self.keyboard = state.clone();
        self.dirty = true;
    }

    fn wake_fd(&self) -> Option<BorrowedFd<'_>> {
        self.wake_fd.as_ref().map(|w| w.as_fd())
    }

    /// Collect asynchronous work and advance authentication and motion without blocking.
    fn update(&mut self, now: Instant) -> AppControl {
        if let Some(wake_fd) = &self.wake_fd {
            wake_fd.drain();
        }
        if let Some(rx) = &self.sleep_rx {
            let mut pending = Vec::new();
            while let Ok(event) = rx.try_recv() {
                pending.push(event);
            }
            for event in pending {
                let wake_event = match event {
                    SleepEvent::Suspending => wake::WakeEvent::Suspend,
                    SleepEvent::Resumed => wake::WakeEvent::Resume,
                };
                self.on_wake_event(wake_event, now);
            }
        }
        self.dirty |= self.widgets.poll();
        if let Some(rx) = &self.wallpaper_rx
            && let Ok((img, seed)) = rx.try_recv()
        {
            if let Some((seed, luma)) = seed {
                // Material You: the colours come from the wallpaper.
                self.palette = mandara_theme::material::palette_from_seed(seed, mandara_theme::SchemeVariant::TonalSpot, self.palette.is_dark);
                self.wallpaper_luma = Some(luma);
                self.widgets_input_rev = self.widgets_input_rev.wrapping_add(1);
            }
            self.set_wallpaper(Some(img));
            self.wallpaper_rx = None;
            self.dirty = true;
        }
        if self.phase == Phase::Checking || self.active_prompt.is_some() {
            self.poll_attempt(now);
        }
        let stamp = Some(crate::widgets::clock::local_stamp(&chrono::Local::now(), self.ticks_seconds()));
        if stamp != self.stamp {
            self.stamp = stamp;
            self.ensure_clock_text();
            self.dirty = true;
        }
        let dt = self.clock.tick(now);
        if self.phase == Phase::Checking && !self.look.reduced_motion {
            self.spinner_elapsed +=
                dt * mandara_core::spring::time_scale() * mandara_core::spring::surface_speed();
        } else if self.phase != Phase::Checking {
            self.spinner_elapsed = 0.0;
        }
        let scan_step = self.scan.step(dt, now, self.look.reduced_motion);
        if scan_step.hold_just_finished || scan_step.dirty {
            self.dirty = true;
        }
        if self.phase == Phase::Unlocking && self.scan.hold_deadline().is_none() {
            self.exit.set_target(1.0);
        }
        let mut moving = false;
        self.morph.set_target(match self.phase {
            Phase::Idle => 0.0,
            Phase::Checking => material::MORPH_CHECKING,
            Phase::Unlocking => 1.0,
        });
        if self.look.reduced_motion {
            self.morph.snap_to_target();
            self.spin.snap_to_target();
        }
        for s in [&mut self.reveal, &mut self.shake, &mut self.exit, &mut self.flash, &mut self.morph, &mut self.spin] {
            moving |= s.step(dt);
        }
        let animate = self.animate_symbols();
        let symbol_window = match self.look.cfg.password_symbols {
            mandara_config::desktop::PasswordSymbols::ShapesToDots => symbols::morph_window(self.look.password_shape_hold()),
            _ => symbols::POP,
        };
        let popping = animate && self.is_secret_input() && (self.typed.last().is_some_and(|t| now.duration_since(*t) < symbol_window) || self.fades.active(now, animate));
        let was_animating = self.animating;
        self.animating = moving
            || popping
            || scan_step.animating
            || (self.phase == Phase::Checking && !self.look.reduced_motion);
        if was_animating && !self.animating {
            self.dirty = true;
        }
        if !self.animating {
            self.clock.idle();
        }
        if self.phase == Phase::Unlocking && self.exit.value() >= 0.97 {
            if self.unlocking_with.take().is_none_or(grace::Grace::claim) {
                return AppControl::Unlock;
            }
            // Something asked for the password since: show the field again.
            self.phase = Phase::Idle;
            self.exit.set_target(0.0);
            self.animating = true;
        }
        if self.deadline.is_some_and(|d| now >= d) {
            return AppControl::Exit;
        }
        AppControl::Continue
    }

    fn needs_redraw(&self) -> bool {
        self.dirty || self.animating
    }

    fn surface_needs_redraw(&self, info: &SurfaceInfo) -> bool {
        if !self.is_settled() || info.focused {
            return self.needs_redraw();
        }
        let blank = self.look.cfg.blank_other_outputs && !self.demo;
        let Some(entry) = self.output_scenes.iter().find(|e| e.matches_surface(info)) else {
            return true;
        };
        let scene = &entry.scene;
        if !scene.settled
            || scene.key.meta.focused
            || scene.key.meta.blank != blank
            || scene.key.meta.logical_width != info.width
            || scene.key.meta.logical_height != info.height
            || scene.key.meta.scale_bits != info.scale.to_bits()
            || scene.soft_alpha_bits != self.soft_alpha.to_bits()
        {
            return true;
        }
        if blank {
            return false;
        }
        let Some(cached_clock) = self
            .cached_clock
            .as_ref()
            .filter(|cached| self.clock_text_matches_current(cached))
        else {
            return true;
        };
        let surface_size = (scene.key.meta.width, scene.key.meta.height);
        let widgets_rev = self.widgets.revision_for(surface_size);
        let widgets_active = !self.look.cfg.widgets.items.is_empty()
            || widgets_rev != 0
            || self.widgets.is_active();
        if widgets_active
            && (self.look.cfg.widgets.items.is_empty()
                || scene.widgets_synced != Some((self.stamp, self.widgets_input_rev, self.widgets.forecast_rev()))
                || self.widgets.needs_spawn_for(surface_size))
        {
            return true;
        }
        !scene.key.matches_unfocused(
            info,
            self.demo,
            self.rtl,
            self.clock_24h,
            mandara_i18n::language(),
            &self.palette,
            &self.fonts,
            &self.look,
            self.wallpaper_rev,
            pixmap_identity(self.wallpaper.as_ref()),
            self.wallpaper_luma.map(f32::to_bits),
            widgets_rev,
            (
                cached_clock.time_text.as_str(),
                cached_clock.ampm.as_deref(),
                cached_clock.date_text.as_deref(),
            ),
        )
    }

    fn drawn(&mut self) {
        self.dirty = false;
    }

    /// Poll pending widget paints promptly; an idle screen follows the clock:
    /// the next minute boundary, or the next second when something shows
    /// seconds. While lock widgets are shown it also looks in once a second
    /// for their data (a forecast arrives without waking the loop).
    fn next_wakeup(&self, now: Instant) -> Duration {
        use chrono::Timelike as _;
        if self.animating || self.widgets.pending() {
            return ANIMATION_TICK;
        }
        let local = chrono::Local::now();
        if let Some(stamp) = self.stamp
            && crate::widgets::clock::local_stamp(&local, self.ticks_seconds()) != stamp
        {
            return Duration::ZERO;
        }
        let mut wait = until_next_tick(local.second(), local.timestamp_subsec_millis(), self.ticks_seconds());
        if self.wallpaper_rx.is_some() {
            // The wallpaper arrives from another thread without waking us.
            wait = wait.min(LOAD_POLL);
        }
        if self.look.cfg.widgets.items.iter().any(|w| w.enabled) {
            wait = wait.min(WIDGET_POLL);
        }
        if self.phase == Phase::Checking {
            wait = wait.min(LOAD_POLL);
            if !self.skips_auth_timeout()
                && let Some(since) = self.checking_since
            {
                wait = wait.min((since + AUTH_TIMEOUT).saturating_duration_since(now));
            }
        }
        if let Some(d) = self.scan.next_deadline() {
            wait = wait.min(d.saturating_duration_since(now));
        }
        if let Some(d) = self.prompt_deadline {
            wait = wait.min(d.saturating_duration_since(now));
        }
        if let Some(d) = self.deadline {
            wait = wait.min(d.saturating_duration_since(now));
        }
        wait
    }

    /// Keep authentication above public widgets and preserve blank secondary outputs.
    fn draw(&mut self, info: &SurfaceInfo, pm: &mut PixmapMut<'_>, now: Instant) {
        let full = DamageList::full(pm.width(), pm.height());
        let _ = self.draw_region(info, pm, now, &full);
    }

    fn draw_region(
        &mut self,
        info: &SurfaceInfo,
        pm: &mut PixmapMut<'_>,
        now: Instant,
        repair: &DamageList,
    ) -> DamageList {
        let (w, h) = (pm.width(), pm.height());
        let full = DamageRect::full(w, h);
        let full_list = DamageList::full(w, h);
        self.scene_visits = self.scene_visits.wrapping_add(1);
        let visit = self.scene_visits;
        let scene_idx = self.output_scenes.iter().position(|e| e.matches_surface(info));

        if !info.focused && self.look.cfg.blank_other_outputs && !self.demo {
            // OLED care: other outputs stay black. Settled before the
            // background is built, so these never cost a cached copy of it.
            pm.fill(tiny_skia::Color::BLACK);
            cache::apply_soft_tint_rect(pm, full, self.soft_alpha);
            let settled = self.is_settled();
            let meta = self.static_scene_meta(info, (w, h), false, true, None);
            let owned_key = cache::StaticSceneKey::from_parts(
                meta,
                &self.palette,
                &self.fonts,
                &self.look,
                &self.user.display,
                ("", None, None),
                "",
            );
            self.store_output_scene(
                info,
                cache::OutputScene {
                    key: owned_key,
                    soft_alpha_bits: self.soft_alpha.to_bits(),
                    settled,
                    layout: cache::SceneLayout::Unfocused,
                    widgets_synced: None,
                    patches: None,
                    prev_auth_rect: DamageRect::EMPTY,
                    prev_avatar_rect: DamageRect::EMPTY,
                    prev_avatar_pose: None,
                    prev_pill_rect: DamageRect::EMPTY,
                    last_used: visit,
                },
            );
            return full_list;
        }

        if !self.is_settled() {
            for entry in &mut self.output_scenes {
                entry.scene.release_patches();
                entry.scene.settled = false;
                entry.scene.prev_auth_rect = DamageRect::EMPTY;
                entry.scene.prev_avatar_rect = DamageRect::EMPTY;
                entry.scene.prev_avatar_pose = None;
                entry.scene.prev_pill_rect = DamageRect::EMPTY;
            }
            self.draw_uncached(info, pm, now);
            return full_list;
        }

        self.ensure_clock_text();
        let widgets_sync_key = (self.stamp, self.widgets_input_rev, self.widgets.forecast_rev());
        let existing_look_matches = scene_idx.is_some_and(|idx| {
            let scene = &self.output_scenes[idx].scene;
            scene.key.look == self.look
                && scene.key.palette == self.palette
                && scene.key.meta.clock_24h == self.clock_24h
                && scene.key.meta.lang == mandara_i18n::language()
                && scene.key.meta.width == w
                && scene.key.meta.height == h
        });
        let widgets_active = !self.look.cfg.widgets.items.is_empty()
            || self.widgets.revision_for((w, h)) != 0
            || self.widgets.is_active();
        let widgets_need_update = widgets_active
            && (self.look.cfg.widgets.items.is_empty()
                || !existing_look_matches
                || scene_idx.is_none_or(|idx| self.output_scenes[idx].scene.widgets_synced != Some(widgets_sync_key))
                || self.widgets.pending());
        if widgets_need_update {
            self.widgets.update(&self.look.cfg.widgets, (w, h), &self.look.widget_fonts, &self.palette, self.clock_24h, true);
        }

        if !info.focused {
            let clock = self.cached_clock.take().expect("clock text populated");
            let clock_ref = (clock.time_text.as_str(), clock.ampm.as_deref(), clock.date_text.as_deref());
            self.draw_uncached_with(info, pm, now, clock_ref, None);
            let meta = self.static_scene_meta(info, (w, h), false, false, None);
            let owned_key = cache::StaticSceneKey::from_parts(
                meta,
                &self.palette,
                &self.fonts,
                &self.look,
                &self.user.display,
                clock_ref,
                "",
            );
            self.cached_clock = Some(clock);
            self.store_output_scene(
                info,
                cache::OutputScene {
                    key: owned_key,
                    soft_alpha_bits: self.soft_alpha.to_bits(),
                    settled: true,
                    layout: cache::SceneLayout::Unfocused,
                    widgets_synced: Some(widgets_sync_key),
                    patches: None,
                    prev_auth_rect: DamageRect::EMPTY,
                    prev_avatar_rect: DamageRect::EMPTY,
                    prev_avatar_pose: None,
                    prev_pill_rect: DamageRect::EMPTY,
                    last_used: visit,
                },
            );
            return full_list;
        }

        for (i, entry) in self.output_scenes.iter_mut().enumerate() {
            if Some(i) != scene_idx {
                entry.scene.release_patches();
            }
        }

        let battery = self.battery_status(now);
        let meta = self.static_scene_meta(info, (w, h), true, false, battery);
        let (key_matches, was_settled, soft_unchanged) = match scene_idx {
            Some(idx) => {
                let clock = self.cached_clock.as_ref().expect("clock text populated");
                let clock_ref = (clock.time_text.as_str(), clock.ampm.as_deref(), clock.date_text.as_deref());
                let scene = &self.output_scenes[idx].scene;
                (
                    scene.key.matches(
                        &meta,
                        &self.palette,
                        &self.fonts,
                        &self.look,
                        &self.user.display,
                        clock_ref,
                        &self.keyboard.layout,
                    ),
                    scene.settled,
                    scene.soft_alpha_bits == self.soft_alpha.to_bits(),
                )
            }
            None => (false, false, false),
        };

        if key_matches && was_settled && soft_unchanged {
            let idx = scene_idx.expect("matched scene index");
            let (layout, prev_auth_rect, prev_avatar_rect, prev_avatar_pose, prev_pill_rect) = {
                let scene = &self.output_scenes[idx].scene;
                (
                    scene.layout,
                    scene.prev_auth_rect,
                    scene.prev_avatar_rect,
                    scene.prev_avatar_pose,
                    scene.prev_pill_rect,
                )
            };
            let (regions, new_avatar_pose) = match layout {
                cache::SceneLayout::Material(ml) => self.material_dynamic_regions(info, (w, h), &ml, prev_avatar_pose),
                cache::SceneLayout::Lower(ll) => (self.lower_dynamic_regions(&ll, (w, h)), None),
                cache::SceneLayout::Unfocused => (cache::DynamicRegions::default(), None),
            };
            let plan = regions.plan_frame(prev_auth_rect, prev_avatar_rect, prev_pill_rect, repair, (w, h));
            let can_partial = self.output_scenes[idx]
                .scene
                .patches
                .as_ref()
                .is_some_and(|patches| patches.covers_all(&plan.paint_list));
            if can_partial {
                let mut patches = self.output_scenes[idx]
                    .scene
                    .patches
                    .take()
                    .expect("verified patches");
                patches.blit_all(pm, &plan.paint_list);
                match layout {
                    cache::SceneLayout::Material(ml) => {
                        let tonal = crate::components::tonal::Tonal::of(&self.palette);
                        if plan.draw_avatar {
                            self.draw_material_avatar(pm, &ml, 1.0, &tonal);
                        }
                        if plan.draw_auth {
                            self.draw_material_auth(info, pm, now, &ml, 1.0, &tonal);
                        }
                        if plan.draw_pill {
                            self.draw_floating_pill(pm, ml.pill, info.scale, 1.0);
                        }
                    }
                    cache::SceneLayout::Lower(ll) => {
                        if plan.draw_auth {
                            self.draw_lower_dynamic(
                                pm,
                                now,
                                &ll,
                                1.0,
                                Some(RestingPillCtx {
                                    slot: &mut patches.resting_pill,
                                    paint_list: &plan.paint_list,
                                }),
                            );
                        }
                        if plan.draw_pill {
                            self.draw_floating_pill(pm, ll.pill, info.scale, 1.0);
                        }
                    }
                    cache::SceneLayout::Unfocused => {}
                }
                for &rect in plan.paint_list.as_slice() {
                    cache::apply_soft_tint_rect(pm, rect, self.soft_alpha);
                }
                let idle = self.is_idle_at_rest();
                let scene = &mut self.output_scenes[idx].scene;
                scene.prev_auth_rect = regions.auth;
                scene.prev_avatar_rect = regions.avatar;
                scene.prev_avatar_pose = new_avatar_pose;
                scene.prev_pill_rect = regions.pill;
                scene.widgets_synced = Some(widgets_sync_key);
                scene.last_used = visit;
                scene.patches = if idle { None } else { Some(patches) };
                return plan.current_damage;
            }
        }

        let (prev_auth_rect, prev_avatar_rect, prev_avatar_pose, prev_pill_rect) = if key_matches && was_settled {
            let scene = &self.output_scenes[scene_idx.expect("matched scene index")].scene;
            (
                scene.prev_auth_rect,
                scene.prev_avatar_rect,
                scene.prev_avatar_pose,
                scene.prev_pill_rect,
            )
        } else {
            (DamageRect::EMPTY, DamageRect::EMPTY, None, DamageRect::EMPTY)
        };

        let clock = self.cached_clock.take().expect("clock text populated");
        let clock_ref = (clock.time_text.as_str(), clock.ampm.as_deref(), clock.date_text.as_deref());
        let layout = {
            let bg = self.background(w, h);
            pm.data_mut().copy_from_slice(bg.data());
            self.widgets.draw(pm, 1.0);
            if self.look.cfg.design == mandara_config::desktop::LockDesign::MaterialYou {
                match self.draw_material_static(info, pm, (0.0, 1.0, 1.0), clock_ref, battery) {
                    Some(ml) => cache::SceneLayout::Material(ml),
                    None => cache::SceneLayout::Unfocused,
                }
            } else if self.look.cfg.design.tokens().is_some() {
                match self.draw_design_static(info, pm, (0.0, 1.0), clock_ref, battery) {
                    Some(ll) => cache::SceneLayout::Lower(ll),
                    None => cache::SceneLayout::Unfocused,
                }
            } else {
                match self.draw_mandara_static(info, pm, (0.0, 1.0), clock_ref, battery) {
                    Some(ll) => cache::SceneLayout::Lower(ll),
                    None => cache::SceneLayout::Unfocused,
                }
            }
        };
        let owned_key = cache::StaticSceneKey::from_parts(
            meta,
            &self.palette,
            &self.fonts,
            &self.look,
            &self.user.display,
            clock_ref,
            &self.keyboard.layout,
        );
        self.cached_clock = Some(clock);

        let (regions, new_avatar_pose) = match layout {
            cache::SceneLayout::Material(ml) => self.material_dynamic_regions(info, (w, h), &ml, prev_avatar_pose),
            cache::SceneLayout::Lower(ll) => (self.lower_dynamic_regions(&ll, (w, h)), None),
            cache::SceneLayout::Unfocused => (cache::DynamicRegions::default(), None),
        };
        let plan = regions.plan_frame(prev_auth_rect, prev_avatar_rect, prev_pill_rect, repair, (w, h));

        let mut patches = if self.is_idle_at_rest() {
            None
        } else {
            let existing = if key_matches && was_settled {
                scene_idx.and_then(|idx| self.output_scenes[idx].scene.patches.take())
            } else {
                None
            };
            let mut active_bounds = DamageList::EMPTY;
            active_bounds.push(regions.auth.union(prev_auth_rect).clamp(w, h));
            if !regions.avatar.is_empty() || !prev_avatar_rect.is_empty() {
                active_bounds.push(regions.avatar.union(prev_avatar_rect).clamp(w, h));
            }
            let pill_rect = regions.pill.union(prev_pill_rect).clamp(w, h);
            if !pill_rect.is_empty() {
                active_bounds.push(pill_rect);
            }
            if let Some(existing_patches) = existing.filter(|p| p.covers_all(&active_bounds)) {
                Some(existing_patches)
            } else {
                let auth_env = match layout {
                    cache::SceneLayout::Material(ml) => self.material_auth_envelope(info, (w, h), &ml),
                    cache::SceneLayout::Lower(ll) => self.lower_auth_envelope(&ll, (w, h)),
                    cache::SceneLayout::Unfocused => DamageRect::EMPTY,
                };
                let auth_rect = auth_env.union(regions.auth).union(prev_auth_rect).clamp(w, h);
                let avatar_env = match layout {
                    cache::SceneLayout::Material(ml) => Self::material_avatar_envelope(info, (w, h), &ml),
                    _ => None,
                };
                cache::Patch::capture(pm, auth_rect).map(|auth_bg| cache::StaticPatches {
                    auth_bg,
                    avatar_bg: avatar_env.and_then(|r| cache::Patch::capture(pm, r)),
                    pill_bg: (!pill_rect.is_empty())
                        .then(|| cache::Patch::capture(pm, pill_rect))
                        .flatten(),
                    resting_pill: None,
                })
            }
        };

        match layout {
            cache::SceneLayout::Material(ml) => {
                let tonal = crate::components::tonal::Tonal::of(&self.palette);
                self.draw_material_avatar(pm, &ml, 1.0, &tonal);
                self.draw_material_auth(info, pm, now, &ml, 1.0, &tonal);
                self.draw_floating_pill(pm, ml.pill, info.scale, 1.0);
            }
            cache::SceneLayout::Lower(ll) => {
                let resting_ctx = patches.as_mut().map(|p| RestingPillCtx {
                    slot: &mut p.resting_pill,
                    paint_list: &full_list,
                });
                self.draw_lower_dynamic(pm, now, &ll, 1.0, resting_ctx);
                self.draw_floating_pill(pm, ll.pill, info.scale, 1.0);
            }
            cache::SceneLayout::Unfocused => {}
        }
        cache::apply_soft_tint_rect(pm, full, self.soft_alpha);

        self.store_output_scene(
            info,
            cache::OutputScene {
                key: owned_key,
                soft_alpha_bits: self.soft_alpha.to_bits(),
                settled: true,
                layout,
                widgets_synced: Some(widgets_sync_key),
                patches,
                prev_auth_rect: regions.auth,
                prev_avatar_rect: regions.avatar,
                prev_avatar_pose: new_avatar_pose,
                prev_pill_rect: regions.pill,
                last_used: visit,
            },
        );

        if key_matches
            && was_settled
            && soft_unchanged
            && repair.contains_rect(full)
            && !plan.current_damage.is_empty()
        {
            plan.current_damage
        } else {
            full_list
        }
    }
}

#[derive(Copy, Clone)]
struct LowerLayout {
    pub fw: f32,
    pub fh: f32,
    pub cx: f32,
    pub s: f32,
    pub unit: f32,
    #[cfg(test)]
    pub top_obstacle_y: f32,
    #[cfg(test)]
    pub halo_geom: Option<(f32, f32, f32)>,
    pub show_avatar: bool,
    pub custom: Option<design::Layout>,
    pub card_top: f32,
    pub avatar_radius: f32,
    pub pw: f32,
    pub ph: f32,
    pub py: f32,
    pub radius: f32,
    pub pill: scan::PillLayout,
}

struct RestingPillCtx<'a> {
    slot: &'a mut Option<cache::RestingPillPatch>,
    paint_list: &'a DamageList,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum LowerStatusKind {
    Error,
    Info,
    Checking,
}

pub(super) fn resolve_field_prompt<'a>(active_prompt: Option<&'a PamPrompt>, look: &'a look::LockLook) -> &'a str {
    if let Some(prompt) = active_prompt {
        let asked = prompt.message.trim_end_matches(':').trim();
        if !asked.is_empty() {
            return asked;
        }
        if !prompt.secret {
            return t("Enter response");
        }
    }
    look.custom_prompt().unwrap_or_else(|| t("Enter password"))
}

fn lower_note_room(lower: &LowerLayout, design: mandara_config::desktop::LockDesign) -> f32 {
    let edge_room = (2.0 * (lower.cx.min(lower.fw - lower.cx) - 24.0 * lower.s)).max(0.0);
    match lower.custom {
        Some(layout) if design != mandara_config::desktop::LockDesign::Meridian => {
            (layout.card_width - 24.0 * lower.unit).max(lower.pw).min(edge_room)
        }
        _ => edge_room,
    }
}

fn resolve_lower_status<'a>(
    note: &'a Option<Note>,
    phase: Phase,
    checking_label: &'static str,
) -> Option<(LowerStatusKind, &'a str)> {
    match note {
        Some(Note::Error(m)) => Some((LowerStatusKind::Error, m.as_str())),
        Some(Note::Info(m)) => Some((LowerStatusKind::Info, m.as_str())),
        None if phase == Phase::Checking => Some((LowerStatusKind::Checking, checking_label)),
        None => None,
    }
}

impl LockScreen {
    #[expect(clippy::too_many_arguments, reason = "surface dimensions, lift, scale and obstacle bounds")]
    fn floating_pill_layout(
        &self,
        fw: f32,
        fh: f32,
        lift: f32,
        unit: f32,
        top_obstacle_y: f32,
        card_top: f32,
        py: f32,
        halo_geom: Option<(f32, f32, f32)>,
    ) -> scan::PillLayout {
        let half_h = scan::PILL_HEIGHT_PX * unit * 0.5;
        let compact_cy = scan::PILL_COMPACT_TOP_PX * unit + half_h;
        let default_cy = scan::PILL_TOP_MARGIN_PX * unit + half_h;
        let base_cy = match self.look.cfg.design {
            mandara_config::desktop::LockDesign::MaterialYou => compact_cy,
            mandara_config::desktop::LockDesign::Meridian => {
                let wide = fw >= fh * design::SPLIT_ASPECT;
                let bottom_obstacle = if wide { py } else { card_top };
                let desired = top_obstacle_y + scan::PILL_BELOW_OBSTACLE_GAP_PX * unit + half_h;
                let max_cy = (bottom_obstacle - half_h - PILL_MERIDIAN_BOTTOM_MARGIN_PX * unit).max(compact_cy);
                desired.clamp(compact_cy, max_cy)
            }
            mandara_config::desktop::LockDesign::ChromeHalo => {
                let default_clearance = (scan::PILL_TOP_MARGIN_PX + scan::PILL_HEIGHT_PX + PILL_HALO_CLEARANCE_PX) * unit;
                if let Some((outer_ring_top, inner_ring_top, clock_y)) = halo_geom
                    && outer_ring_top < default_clearance
                {
                    let gap_top = top_obstacle_y;
                    let gap_bottom = card_top - design::PANEL_PAD * unit;
                    let required = scan::PILL_HEIGHT_PX * unit + PILL_HALO_GAP_EXTRA_PX * unit;
                    if gap_bottom - gap_top >= required {
                        (gap_top + gap_bottom) * 0.5
                    } else {
                        (inner_ring_top + clock_y) * 0.5
                    }
                } else {
                    default_cy
                }
            }
            _ => default_cy,
        };
        scan::PillLayout { cx: fw / 2.0, cy: base_cy + lift * PILL_LIFT_FACTOR, unit }
    }

    fn draw_floating_pill(&self, pm: &mut PixmapMut<'_>, layout: scan::PillLayout, scale: f32, alpha: f32) {
        if !self.scan.is_pill_visible() {
            return;
        }
        let ctx = scan::PaintCtx {
            palette: &self.palette,
            alpha,
            scale,
            reduced_motion: self.look.reduced_motion,
        };
        self.scan.draw_floating_pill(pm, layout, &ctx);
    }
    fn draw_uncached(&mut self, info: &SurfaceInfo, pm: &mut PixmapMut<'_>, now: Instant) {
        let (w, h) = (pm.width(), pm.height());
        if !info.focused && self.look.cfg.blank_other_outputs && !self.demo {
            // OLED care: other outputs stay black. Settled before the
            // background is built, so these never cost a cached copy of it.
            pm.fill(tiny_skia::Color::BLACK);
            cache::apply_soft_tint_rect(pm, DamageRect::full(w, h), self.soft_alpha);
            return;
        }
        self.ensure_clock_text();
        let battery = if info.focused { self.battery_status(now) } else { None };
        // Clock + date.
        self.widgets.update(&self.look.cfg.widgets, (w, h), &self.look.widget_fonts, &self.palette, self.clock_24h, true);
        let clock = self.cached_clock.take().expect("clock text populated");
        let clock_ref = (clock.time_text.as_str(), clock.ampm.as_deref(), clock.date_text.as_deref());
        self.draw_uncached_with(info, pm, now, clock_ref, battery);
        self.cached_clock = Some(clock);
    }

    fn draw_uncached_with(
        &mut self,
        info: &SurfaceInfo,
        pm: &mut PixmapMut<'_>,
        now: Instant,
        clock_text: (&str, Option<&str>, Option<&str>),
        battery: Option<(u8, bool)>,
    ) {
        let s = info.scale;
        let (w, h) = (pm.width(), pm.height());
        let full = DamageRect::full(w, h);
        let bg = self.background(w, h);
        pm.data_mut().copy_from_slice(bg.data());
        let reveal = self.reveal.value().clamp(0.0, 1.2);
        let exit = self.exit.value().clamp(0.0, 1.0);
        let presence = (reveal.min(1.0) * (1.0 - exit)).clamp(0.0, 1.0);
        // In the demo the whole surface fades (the desktop shows through);
        // a real lock keeps its opaque backdrop and fades only the content.
        let alpha = if self.demo { 1.0 } else { presence };
        let lift = (1.0 - reveal) * 28.0 * s - exit * 22.0 * s;

        self.widgets.draw(pm, alpha);
        if self.look.cfg.design == mandara_config::desktop::LockDesign::MaterialYou {
            self.draw_material(info, pm, now, clock_text, battery);
            cache::apply_soft_tint_rect(pm, full, self.soft_alpha);
            return;
        }
        if self.look.cfg.design.tokens().is_some() {
            self.draw_design(info, pm, now, (lift, alpha, presence), clock_text, battery);
            cache::apply_soft_tint_rect(pm, full, self.soft_alpha);
            return;
        }
        if let Some(lower) = self.draw_mandara_static(info, pm, (lift, alpha), clock_text, battery) {
            self.draw_lower_dynamic(pm, now, &lower, alpha, None);
            self.draw_floating_pill(pm, lower.pill, s, alpha);
        }
        if self.demo {
            paint::fade(pm, presence);
        }
        cache::apply_soft_tint_rect(pm, full, self.soft_alpha);
    }

    fn draw_mandara_static(
        &mut self,
        info: &SurfaceInfo,
        pm: &mut PixmapMut<'_>,
        (lift, alpha): (f32, f32),
        (time, ampm, date): (&str, Option<&str>, Option<&str>),
        battery: Option<(u8, bool)>,
    ) -> Option<LowerLayout> {
        let s = info.scale;
        let p = self.palette.clone();
        let (fw, fh) = (pm.width() as f32, pm.height() as f32);
        let cx = fw / 2.0;
        let logical_h = info.height as f32;
        // One unit = a logical px on a 1080 px tall screen, in physical px.
        let unit = L::scale(logical_h) * s;
        let clock_size = L::CLOCK_SIZE * unit * self.look.cfg.clock_scale() * if self.look.compact() { COMPACT_CLOCK } else { 1.0 };
        let stacked = self.look.stacked() && !self.look.custom_time;
        // The date sits over the clock, as on the login screen.
        self.draw_date(pm, date, cx, L::DATE_TOP * unit + lift, alpha, unit);
        let display = self.fonts.display.clone();
        let clock_font = Font { family: &display, size: clock_size, weight: if stacked { STACK_WEIGHT } else { L::CLOCK_WEIGHT }, tabular: true, tracking: -0.01 };
        let clock_y = L::CLOCK_TOP * unit + lift;
        let has_info = !self.look.info_parts().is_empty();
        let top_obstacle_y = if stacked {
            // Hours over minutes, centred; the date follows the block.
            let (hours, minutes) = time.split_once(':').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((time.to_string(), String::new()));
            let (_, line_h) = self.text.measure(&hours, &clock_font);
            paint::glow(pm, cx, clock_y + line_h, line_h, paint::skia(p.primary_glow, 0.14 * alpha));
            self.draw_clock_text(pm, &hours, &clock_font, cx, clock_y, p.on_surface, alpha, false);
            self.draw_clock_text(pm, &minutes, &clock_font, cx, clock_y + line_h * STACK_LINE, p.primary, alpha, true);
            let th = line_h * (1.0 + STACK_LINE);
            let info_y = clock_y + th * 0.98;
            self.draw_info(pm, cx, info_y, alpha, s, f32::INFINITY);
            if has_info { info_y + INFO_TEXT * s * 1.6 } else { clock_y + th }
        } else {
            let (tw, th) = self.text.measure(time, &clock_font);
            let ui_font = self.fonts.ui.clone();
            let ampm_font = Font { family: &ui_font, size: clock_size * 0.2, weight: 500, tabular: false, tracking: 0.06 };
            let ampm_w = ampm.map(|a| self.text.measure(a, &ampm_font).0 + 10.0 * s).unwrap_or(0.0);
            let clock_x = cx - (tw + ampm_w) / 2.0;
            // Soft glow behind the digits.
            paint::glow(pm, cx, clock_y + th * 0.5, tw * 0.7, paint::skia(p.primary_glow, 0.14 * alpha));
            self.draw_clock_text_at(pm, time, &clock_font, clock_x, clock_y, p.on_surface, alpha, false);
            if let Some(a) = ampm {
                self.text.draw(pm, a, &ampm_font, clock_x + tw + 10.0 * s, clock_y + th * 0.62, p.on_surface_variant, alpha);
            }
            let info_y = clock_y + th * 0.98;
            self.draw_info(pm, cx, info_y, alpha, s, f32::INFINITY);
            if has_info { info_y + INFO_TEXT * s * 1.6 } else { clock_y + th }
        };
        if !info.focused {
            return None;
        }
        let lower = self.lower_layout(fw, fh, cx, lift, s, unit, top_obstacle_y, None);
        self.draw_lower_static(pm, &lower, alpha, battery);
        Some(lower)
    }

    #[expect(clippy::too_many_arguments, reason = "surface dimensions, lift, scale and obstacle bounds")]
    fn lower_layout(
        &self,
        fw: f32,
        fh: f32,
        cx: f32,
        lift: f32,
        s: f32,
        unit: f32,
        top_obstacle_y: f32,
        halo_geom: Option<(f32, f32, f32)>,
    ) -> LowerLayout {
        let show_avatar = self.look.cfg.show_avatar && self.look.cfg.design != mandara_config::desktop::LockDesign::Meridian;
        let custom = design::layout_for(self.look.cfg.design, fw, fh, s, unit, self.rtl, show_avatar, self.look.cfg.field_width());
        let tokens = self.look.cfg.design.tokens();
        let default_card_top = fh / 2.0 + (L::CARD_CENTER - L::card_height(show_avatar) / 2.0) * unit + lift * 0.6;
        let card_top = custom.map_or(default_card_top, |layout| layout.top + lift * 0.6);
        let avatar_radius = tokens.map_or(L::AVATAR, |tokens| tokens.avatar) / 2.0 * unit;
        let pw = custom.map_or_else(
            || (self.look.cfg.field_width() * unit).min(fw - 48.0 * s).max(160.0 * s),
            |layout| layout.field_width,
        );
        let ph = tokens.map_or(L::FIELD_H, |tokens| tokens.field_height) * unit;
        let py = fh / 2.0 + (L::FIELD_CENTER - L::FIELD_H / 2.0) * unit + lift * 0.6;
        let py = custom.map_or(py, |layout| layout.field_y + lift * 0.6);
        let radius = tokens.map_or(ph / 2.0, |tokens| tokens.card_radius.min(tokens.field_height / 2.0) * unit);
        let pill = self.floating_pill_layout(fw, fh, lift, unit, top_obstacle_y, card_top, py, halo_geom);
        LowerLayout {
            fw,
            fh,
            cx,
            s,
            unit,
            #[cfg(test)]
            top_obstacle_y,
            #[cfg(test)]
            halo_geom,
            show_avatar,
            custom,
            card_top,
            avatar_radius,
            pw,
            ph,
            py,
            radius,
            pill,
        }
    }
    /// Renders clock text centered on `cx` according to `lock.clock_color`.
    #[expect(clippy::too_many_arguments, reason = "clock coordinates, palette default and gradient direction")]
    pub(super) fn draw_clock_text(&mut self, pm: &mut PixmapMut<'_>, text: &str, font: &Font<'_>, cx: f32, y: f32, default_color: Color, alpha: f32, reverse_gradient: bool) -> (f32, f32) {
        let (w, h) = self.text.measure(text, font);
        self.draw_clock_text_at(pm, text, font, cx - w / 2.0, y, default_color, alpha, reverse_gradient);
        (w, h)
    }

    /// Renders clock text at `(x, y)` according to `lock.clock_color`.
    #[expect(clippy::too_many_arguments, reason = "clock coordinates, palette default and gradient direction")]
    pub(super) fn draw_clock_text_at(&mut self, pm: &mut PixmapMut<'_>, text: &str, font: &Font<'_>, x: f32, y: f32, default_color: Color, alpha: f32, reverse_gradient: bool) -> (f32, f32) {
        let p = &self.palette;
        match self.look.cfg.clock_color {
            mandara_config::desktop::LockClockColor::Surface => {
                self.text.draw(pm, text, font, x, y, default_color, alpha);
                self.text.measure(text, font)
            }
            mandara_config::desktop::LockClockColor::Accent => {
                let c = if reverse_gradient { p.secondary } else { p.primary };
                self.text.draw(pm, text, font, x, y, c, alpha);
                self.text.measure(text, font)
            }
            mandara_config::desktop::LockClockColor::Gradient => {
                let (from, to) = if reverse_gradient { (p.accent_gradient_end, p.accent_gradient_start) } else { (p.accent_gradient_start, p.accent_gradient_end) };
                self.text.draw_gradient(pm, text, font, x, y, from, to, alpha)
            }
            mandara_config::desktop::LockClockColor::Dim => {
                self.text.draw(pm, text, font, x, y, p.on_surface_variant, alpha);
                self.text.measure(text, font)
            }
        }
    }

    pub(super) fn draw_field_input(&mut self, pm: &mut PixmapMut<'_>, (left, right, cy): (f32, f32, f32), text_px: f32, alpha: f32, now: Instant) {
        if self.is_secret_input() || self.phase != Phase::Idle {
            self.draw_password_symbols(pm, (left, right, cy), text_px, alpha, now);
            return;
        }
        if self.password.is_empty() {
            return;
        }
        let Self { fonts, text, password, palette, rtl, .. } = self;
        let font = Font { family: &fonts.ui, size: text_px, weight: 400, tabular: false, tracking: 0.0 };
        let room = (right - left).max(0.0);
        let input = password.as_str();
        let shown = if text.measure_once(input, &font).0 <= room {
            input
        } else {
            let starts: Vec<usize> = input.char_indices().map(|(i, _)| i).collect();
            let pos = starts.partition_point(|&idx| text.measure_once(&input[idx..], &font).0 > room);
            starts.get(pos).map_or("", |&idx| &input[idx..])
        };
        if shown.is_empty() {
            return;
        }
        let (tw, th) = text.measure_once(shown, &font);
        let x = if *rtl { right - tw } else { left };
        text.draw_once(pm, shown, &font, x, cy - th / 2.0, palette.on_surface, alpha);
    }

    /// Renders masked password characters in the field, shared across all
    /// lock-screen designs: `dots`, `shapes`, or `shapes-to-dots` morph.
    pub(super) fn draw_password_symbols(&mut self, pm: &mut PixmapMut<'_>, (left, right, cy): (f32, f32, f32), text_px: f32, alpha: f32, now: Instant) {
        let on_surface = self.palette.on_surface;
        let n = self.dots_visible();
        let left = left.round();
        let width = right.round() - left;
        let row = Row::new(width, text_px, 1.0);
        let mode = self.look.cfg.password_symbols;
        let hold = self.look.password_shape_hold();
        let dot_d = (text_px * symbols::DOT_EM).round();
        let animate = self.animate_symbols();
        let elapsed = self.spinner_elapsed;
        let checking = self.phase == Phase::Checking;
        let seed = self.symbol_seed;
        let draw_path = |pm: &mut PixmapMut<'_>, x: f32, path: &tiny_skia::Path, d: f32, scale: f32, opacity: f32, slot: usize| {
            let wave = if checking && animate { 0.45 + 0.55 * ((elapsed * 6.0 - slot as f32 * 0.55).sin() * 0.5 + 0.5) } else { 1.0 };
            let k = d * scale.max(0.0);
            let (cx, sy) = (x + row.size / 2.0, cy.round());
            let tr = tiny_skia::Transform::from_row(k, 0.0, 0.0, k, cx - k / 2.0, sy - k / 2.0);
            pm.fill_path(path, &paint::solid(on_surface, alpha * opacity * wave), tiny_skia::FillRule::Winding, tr, None);
        };
        let first = row.first_shown(n);
        for ix in first..n {
            let Some(x) = row.left(ix, n, left, width, self.rtl) else { continue };
            let slot = ix - first;
            match (mode, self.phase, self.typed.get(ix)) {
                (mandara_config::desktop::PasswordSymbols::Dots, _, Some(at)) if self.phase == Phase::Idle => {
                    let (scale, opacity) = symbols::appear(now.saturating_duration_since(*at), animate);
                    if let Some(path) = Symbol::Circle.skia_path() {
                        draw_path(pm, x, path, dot_d, scale, opacity, slot);
                    }
                }
                (mandara_config::desktop::PasswordSymbols::Dots, _, _) => {
                    if let Some(path) = Symbol::Circle.skia_path() {
                        draw_path(pm, x, path, dot_d, 1.0, 1.0, slot);
                    }
                }
                (mandara_config::desktop::PasswordSymbols::Shapes, Phase::Idle, Some(at)) => {
                    let (scale, opacity) = symbols::appear(now.saturating_duration_since(*at), animate);
                    if let Some(path) = symbols::symbol_at(seed, ix).skia_path() {
                        draw_path(pm, x, path, row.size, scale, opacity, slot);
                    }
                }
                (mandara_config::desktop::PasswordSymbols::Shapes, _, _) => {
                    if let Some(path) = symbols::symbol_at(seed, ix).skia_path() {
                        draw_path(pm, x, path, row.size, 1.0, 1.0, slot);
                    }
                }
                (mandara_config::desktop::PasswordSymbols::ShapesToDots, Phase::Idle, Some(at)) => {
                    let age = now.saturating_duration_since(*at);
                    let (morph_t, scale, opacity) = symbols::morph_state(age, hold, animate);
                    if morph_t >= 1.0 - f32::EPSILON {
                        if let Some(path) = Symbol::Circle.skia_path() {
                            draw_path(pm, x, path, dot_d, scale, opacity, slot);
                        }
                    } else {
                        let d = row.size + (dot_d - row.size) * morph_t;
                        let shape = symbols::distinct_symbol_at(seed, ix);
                        if let Some(morphed) = symbols::morph_skia_path(shape, morph_t) {
                            draw_path(pm, x, &morphed, d, scale, opacity, slot);
                        } else if let Some(path) = shape.skia_path() {
                            draw_path(pm, x, path, d, scale, opacity, slot);
                        }
                    }
                }
                (mandara_config::desktop::PasswordSymbols::ShapesToDots, _, _) => {
                    if let Some(path) = Symbol::Circle.skia_path() {
                        draw_path(pm, x, path, dot_d, 1.0, 1.0, slot);
                    }
                }
            }
        }
        if self.phase == Phase::Idle {
            for (ix, scale, opacity) in self.fades.live(now, animate) {
                let Some(x) = row.left(ix, n, left, width, self.rtl) else { continue };
                match mode {
                    mandara_config::desktop::PasswordSymbols::Shapes => {
                        if let Some(path) = symbols::symbol_at(seed, ix).skia_path() {
                            draw_path(pm, x, path, row.size, scale, opacity, 0);
                        }
                    }
                    mandara_config::desktop::PasswordSymbols::Dots | mandara_config::desktop::PasswordSymbols::ShapesToDots => {
                        if let Some(path) = Symbol::Circle.skia_path() {
                            draw_path(pm, x, path, dot_d, scale, opacity, 0);
                        }
                    }
                }
            }
        }
    }

    /// The date line over the clock.
    fn draw_date(&mut self, pm: &mut PixmapMut<'_>, date: Option<&str>, cx: f32, y: f32, alpha: f32, unit: f32) {
        let Some(date) = date else {
            return;
        };
        let p = self.palette.clone();
        let date_font = Font { family: &self.fonts.ui, size: L::DATE_SIZE * unit, weight: L::DATE_WEIGHT, tabular: true, tracking: 0.0 };
        self.text.draw_centered(pm, date, &date_font, cx, y, p.on_surface, alpha * 0.9);
    }

    /// The info line (weather · now playing · notifications) under the
    /// clock, at most `room` physical px wide.
    fn draw_info(&mut self, pm: &mut PixmapMut<'_>, cx: f32, y: f32, alpha: f32, s: f32, room: f32) {
        const DOT: &str = "·";
        let ink = self.palette.on_surface_variant;
        let font = Font { family: &self.fonts.ui, size: INFO_TEXT * s, weight: 450, tabular: true, tracking: 0.01 };
        let gap = INFO_GAP * s;
        let room = room.min(2.0 * (cx.min(pm.width() as f32 - cx) - INFO_MARGIN * s));
        let parts = info_parts(&mut self.text, &self.look, self.rtl, &font, room, 0.0, gap);
        let mut x = cx - (parts.iter().map(|(_, w)| w + gap).sum::<f32>() - gap) / 2.0;
        for (i, (text, w)) in parts.iter().enumerate() {
            if i > 0 {
                self.text.draw_centered(pm, DOT, &font, x - gap / 2.0, y, ink, alpha * 0.8);
            }
            self.text.draw(pm, text, &font, x, y, ink, alpha * 0.8);
            x += w + gap;
        }
    }

    /// Avatar, name, password pill, status and footer (focused output).
    fn draw_lower_static(
        &mut self,
        pm: &mut PixmapMut<'_>,
        lower: &LowerLayout,
        alpha: f32,
        battery: Option<(u8, bool)>,
    ) {
        let p = self.palette.clone();
        let (fw, fh, cx, s, unit) = (lower.fw, lower.fh, lower.cx, lower.s, lower.unit);
        let tokens = self.look.cfg.design.tokens();
        let card_top = lower.card_top;
        let r = lower.avatar_radius;
        let ay = card_top + r;
        let avatar_shape = self.look.cfg.avatar_shape;
        // Avatar with accent rim and glow.
        if lower.show_avatar {
            paint::glow(pm, cx, ay, r * 2.4, paint::skia(p.primary_glow, 0.28 * alpha));
            let shadow_radius = match avatar_shape {
                mandara_config::desktop::LockAvatarShape::Circle => r,
                mandara_config::desktop::LockAvatarShape::Squircle => r * 0.72,
                mandara_config::desktop::LockAvatarShape::RoundedSquare => r * 0.48,
                mandara_config::desktop::LockAvatarShape::Scalloped => r * 0.85,
            };
            paint::soft_shadow(pm, cx - r, ay - r, r * 2.0, r * 2.0, shadow_radius, 14.0 * s, 0.30 * alpha);
            let avatar_outline = avatar_path(avatar_shape, cx, ay, r);
            match &self.avatar {
                Some(img) => paint::image_in_path(pm, img, (cx - r, ay - r, r * 2.0), &avatar_outline, alpha),
                None => {
                    let fillp = paint::linear((cx - r, ay - r), (cx + r, ay + r), paint::skia(p.accent_gradient_start, alpha), paint::skia(p.accent_gradient_end, alpha));
                    paint::fill(pm, &avatar_outline, &fillp);
                    let mono = Font { family: &self.fonts.display, size: r * 0.82, weight: 500, tabular: false, tracking: 0.0 };
                    let letters = initials(&self.user.display);
                    let (_, lh) = self.text.measure(&letters, &mono);
                    self.text.draw_centered(pm, &letters, &mono, cx, ay - lh / 2.0, p.on_primary, alpha);
                }
            }
            let rim = paint::linear((cx - r, ay - r), (cx + r, ay + r), paint::skia(p.accent_gradient_start, 0.95 * alpha), paint::skia(p.accent_gradient_end, 0.95 * alpha));
            paint::stroke(pm, &avatar_path(avatar_shape, cx, ay, r + AVATAR_RIM_OFFSET_PX * s), &rim, 2.5 * s);
        }

        let name_font = Font { family: &self.fonts.ui, size: tokens.map_or(L::NAME_SIZE, |tokens| tokens.name) * unit, weight: 600, tabular: false, tracking: 0.0 };
        // Without the avatar the card is just the name.
        let name_y = if lower.show_avatar { ay + r + L::NAME_GAP * unit } else { card_top };
        let heading = self.look.resolved_greeting(&self.user.display);
        self.text.draw_centered(pm, &heading, &name_font, lower.custom.map_or(cx, |layout| layout.name_x), name_y, p.on_surface, alpha);

        // Footer: demo hint, keyboard layout.
        let foot = Font { family: &self.fonts.ui, size: 12.5 * s, weight: 450, tabular: false, tracking: 0.02 };
        if self.demo {
            self.text.draw_centered(pm, t("Preview — any password unlocks · Esc closes"), &foot, cx, fh - 44.0 * s, p.on_surface_variant, 0.8 * alpha);
        }
        if !self.keyboard.layout.is_empty() {
            let (lw, _) = self.text.measure(&self.keyboard.layout, &foot);
            self.text.draw(pm, &self.keyboard.layout, &foot, fw - lw - 28.0 * s, fh - 44.0 * s, p.on_surface_variant, 0.65 * alpha);
        }
        if let Some((pct, charging)) = battery {
            let label = if charging { format!("{pct}% ⚡") } else { format!("{pct}%") };
            let ink = if pct <= self.look.cfg.low_battery() && !charging { p.urgent_coral } else { p.on_surface_variant };
            self.text.draw(pm, &label, &foot, 28.0 * s, fh - 44.0 * s, ink, 0.75 * alpha);
        }
    }

    fn pill_shadow_spread(&self, s: f32) -> f32 {
        if self.look.cfg.design == mandara_config::desktop::LockDesign::Meridian {
            return 0.0;
        }
        match self.look.cfg.field_style {
            mandara_config::desktop::LockFieldStyle::Glass if self.look.cfg.design.tokens().is_none() => 18.0 * s,
            mandara_config::desktop::LockFieldStyle::Solid => 14.0 * s,
            _ => 0.0,
        }
    }

    fn resting_pill_rect(&self, lower: &LowerLayout, (w, h): (u32, u32)) -> DamageRect {
        let s = lower.s;
        let unit = lower.unit;
        let px = lower.cx - lower.pw / 2.0;
        let py = lower.py;
        let spread = self.pill_shadow_spread(s);
        let pad = (4.0 * s.max(unit)).max(4.0);
        DamageRect::from_f32_bounds(
            px - spread - pad,
            py - spread - pad,
            px + lower.pw + spread + pad,
            py + lower.ph + spread * 1.25 + pad,
            w,
            h,
        )
    }

    fn lower_auth_envelope(&self, lower: &LowerLayout, (w, h): (u32, u32)) -> DamageRect {
        let s = lower.s;
        let unit = lower.unit;
        let px = lower.cx - lower.pw / 2.0;
        let py = lower.py;
        let spread = self.pill_shadow_spread(s);
        let aa_pad = (4.0 * s.max(unit)).max(4.0);
        let shake_pad = MAX_AUTH_SHAKE_PX * s;
        let by = py + lower.ph / 2.0;
        let text_px = PASSWORD_TEXT_PX * s;
        let x0 = px - shake_pad - spread - aa_pad;
        let x1 = px + lower.pw + shake_pad + spread + aa_pad;
        let y0 = (py - spread - aa_pad).min(by - text_px * 1.2);
        let y1 = (py + lower.ph + spread * 1.25 + unit + aa_pad)
            .max(py + lower.ph + AUTH_LOWER_BELOW_PX * s.max(unit));
        DamageRect::from_f32_bounds(x0, y0, x1, y1, w, h)
    }

    fn lower_dynamic_regions(&mut self, lower: &LowerLayout, (w, h): (u32, u32)) -> cache::DynamicRegions {
        let (cx, s, unit) = (lower.cx, lower.s, lower.unit);
        let (pw, ph, py) = (lower.pw, lower.ph, lower.py);
        let px = cx - pw / 2.0 + self.shake.value() * s;
        let spread = self.pill_shadow_spread(s);
        let aa_pad = (4.0 * s.max(unit)).max(4.0);
        let mut x0 = px - spread - aa_pad;
        let mut x1 = px + pw + spread + aa_pad;
        let mut y0 = py - spread - aa_pad;
        let mut y1 = py + ph + spread * 1.25 + unit + aa_pad;

        let bx = px + pw - ph / 2.0;
        let by = py + ph / 2.0;
        let br = (ph / 2.0 - BADGE_MARGIN_PX * s).max(0.0);
        let badge_r = br + aa_pad;
        x0 = x0.min(bx - badge_r);
        x1 = x1.max(bx + badge_r);
        y0 = y0.min(by - badge_r);
        y1 = y1.max(by + badge_r);

        let text_px = PASSWORD_TEXT_PX * s;
        y0 = y0.min(by - text_px * 1.2);
        y1 = y1.max(by + text_px * 1.2);

        let mut y = py + ph + 14.0 * s;
        let design = self.look.cfg.design;
        let checking_label = self.checking_label();
        {
            let Self { fonts, text, note, phase, keyboard, .. } = self;
            let note_font = Font { family: &fonts.ui, size: 14.0 * s, weight: 500, tabular: false, tracking: 0.0 };
            let note_room = lower_note_room(lower, design);
            let text_pad = 14.0 * s;
            if let Some((_, raw)) = resolve_lower_status(note, *phase, checking_label) {
                let shown = text.shortened_cow(raw, &note_font, note_room);
                let (tw, th) = text.measure(&shown, &note_font);
                x0 = x0.min(cx - tw / 2.0 - text_pad);
                x1 = x1.max(cx + tw / 2.0 + text_pad);
                y0 = y0.min(y - 8.0 * s);
                y1 = y1.max(y + th + 10.0 * s);
                y += th + 6.0 * s;
            }
            if keyboard.caps_lock {
                let caps = t("Caps Lock is on");
                let (cw, ch) = text.measure(caps, &note_font);
                let chip_w = cw + 34.0 * s;
                let chip_h = ch + 8.0 * s;
                x0 = x0.min(cx - chip_w / 2.0 - 4.0 * s);
                x1 = x1.max(cx + chip_w / 2.0 + 4.0 * s);
                y0 = y0.min(y - 4.0 * s);
                y1 = y1.max(y + chip_h + 6.0 * s);
            }
        }

        let pill = self.scan.pill_bounds(lower.pill, (w, h));
        cache::DynamicRegions {
            auth: DamageRect::from_f32_bounds(x0, y0, x1, y1, w, h),
            avatar: DamageRect::EMPTY,
            avatar_dirty: false,
            pill,
        }
    }

    fn draw_lower_dynamic(
        &mut self,
        pm: &mut PixmapMut<'_>,
        now: Instant,
        lower: &LowerLayout,
        alpha: f32,
        resting_pill: Option<RestingPillCtx<'_>>,
    ) {
        let (cx, s, unit) = (lower.cx, lower.s, lower.unit);
        let (pw, ph, py, radius) = (lower.pw, lower.ph, lower.py, lower.radius);
        let design = self.look.cfg.design;
        let tokens = design.tokens();
        let field_style = self.look.cfg.field_style;
        // The password field.
        let px = cx - pw / 2.0 + self.shake.value() * s;
        let pill = paint::rounded_rect(px, py, pw, ph, radius);
        let n = self.dots_visible();
        let active = n > 0 || self.phase != Phase::Idle;
        let flash = self.flash.value().clamp(0.0, 1.0);
        let error = matches!(self.note, Some(Note::Error(_)));
        let bx = px + pw - ph / 2.0;
        let by = py + ph / 2.0;
        let br = (ph / 2.0 - BADGE_MARGIN_PX * s).max(0.0);
        let spread = self.pill_shadow_spread(s);
        let cacheable_resting_pill = self.shake.value() == 0.0 && spread > 0.0;

        {
            let p = &self.palette;
            let underline_ink = if flash > 0.01 {
                p.primary.mix(p.urgent_coral, flash)
            } else if error {
                p.urgent_coral
            } else if active {
                p.primary
            } else {
                p.outline
            };

            let draw_backdrop = |pm: &mut PixmapMut<'_>| {
                if design == mandara_config::desktop::LockDesign::Meridian {
                    paint::fill(pm, &paint::rounded_rect(px, py + ph, pw, unit, 0.0), &paint::solid(p.primary, alpha));
                } else {
                    match field_style {
                        mandara_config::desktop::LockFieldStyle::Glass => {
                            if tokens.is_some() {
                                paint::fill(pm, &pill, &paint::solid(p.surface_dim, alpha));
                                paint::stroke(pm, &pill, &paint::solid(p.outline, alpha * 0.5), unit);
                            } else {
                                paint::soft_shadow(pm, px, py, pw, ph, radius, 18.0 * s, 0.32 * alpha);
                                paint::fill(pm, &pill, &paint::solid(p.surface_container_high, 0.58 * alpha));
                                let sheen = paint::linear((px, py), (px, py + ph), paint::skia(Color::hex("#ffffff"), 0.07 * alpha), paint::skia(Color::hex("#ffffff"), 0.0));
                                paint::fill(pm, &pill, &sheen);
                                paint::glass_rim(pm, &pill, px, py, pw, ph, p.specular_rim_light, p.specular_rim_shadow, alpha, 1.0 * s);
                            }
                        }
                        mandara_config::desktop::LockFieldStyle::Solid => {
                            paint::soft_shadow(pm, px, py, pw, ph, radius, 14.0 * s, 0.24 * alpha);
                            paint::fill(pm, &pill, &paint::solid(p.surface_container, 0.94 * alpha));
                            paint::stroke(pm, &pill, &paint::solid(p.outline, 0.55 * alpha), 1.0 * s);
                        }
                        mandara_config::desktop::LockFieldStyle::Outlined => {
                            paint::fill(pm, &pill, &paint::solid(p.surface_container_high, 0.22 * alpha));
                            paint::stroke(pm, &pill, &paint::solid(if active { p.primary } else { p.outline }, 0.85 * alpha), 1.5 * s);
                        }
                        mandara_config::desktop::LockFieldStyle::Underline => {
                            paint::fill(pm, &paint::rounded_rect(px, py + ph - 2.0 * s, pw, 2.0 * s, s), &paint::solid(underline_ink, alpha));
                        }
                    }
                }
            };

            if let Some(RestingPillCtx { slot, paint_list }) = resting_pill
                && cacheable_resting_pill
            {
                let pill_rect = self.resting_pill_rect(lower, (pm.width(), pm.height()));
                let key = cache::RestingPillKey { rect: pill_rect, design, field_style };
                if let Some(cached) = slot.as_ref().filter(|c| c.key == key) {
                    for &rect in paint_list.as_slice() {
                        cached.patch.blit_clipped(pm, rect);
                    }
                } else {
                    draw_backdrop(pm);
                    if paint_list.contains_rect(pill_rect) {
                        *slot = cache::Patch::capture(pm, pill_rect)
                            .map(|patch| cache::RestingPillPatch { key, patch });
                    }
                }
            } else {
                draw_backdrop(pm);
            }

            if flash > 0.01 && field_style != mandara_config::desktop::LockFieldStyle::Underline {
                paint::stroke(pm, &pill, &paint::solid(p.urgent_coral, flash * alpha), 1.6 * s);
            }

            // Trailing button: lock glyph → arrow → spinner.
            let match_tint = self.scan.match_tint();
            let miss_pulse = self.scan.miss_pulse();
            let is_matched = self.scan.state() == scan::ScanState::Matched;
            let is_biometric_scanning = self.is_biometric_scanning();
            let badge_ground = if design == mandara_config::desktop::LockDesign::Meridian
                || field_style == mandara_config::desktop::LockFieldStyle::Underline
                || (tokens.is_some() && field_style == mandara_config::desktop::LockFieldStyle::Glass)
            {
                p.surface_dim
            } else if field_style == mandara_config::desktop::LockFieldStyle::Solid {
                p.surface_container
            } else {
                p.surface_container_high
            };

            let ignite = scan::badge_ignite(self.scan.open());
            let ink = if is_matched || match_tint > scan::ACTIVE_EPSILON {
                let start = scan::mix_match_color(p.accent_gradient_start, p, match_tint);
                let end = scan::mix_match_color(p.accent_gradient_end, p, match_tint);
                let grad = paint::linear((bx - br, by - br), (bx + br, by + br), paint::skia(start, alpha), paint::skia(end, alpha));
                paint::fill(pm, &paint::circle(bx, by, br), &grad);
                let mid = start.mix(end, 0.5);
                scan::match_ink(mid, p.on_primary, p, match_tint)
            } else if is_biometric_scanning {
                if ignite > scan::PILL_VISIBLE_EPSILON {
                    let grad = paint::linear(
                        (bx - br, by - br),
                        (bx + br, by + br),
                        paint::skia(p.accent_gradient_start, ignite * alpha),
                        paint::skia(p.accent_gradient_end, ignite * alpha),
                    );
                    paint::fill(pm, &paint::circle(bx, by, br), &grad);
                }
                let mid = p.accent_gradient_start.mix(p.accent_gradient_end, 0.5);
                let eff_bg = badge_ground.mix(mid, ignite);
                let preferred = p.on_surface_variant.mix(p.on_primary, ignite);
                scan::contrast_ink(eff_bg, preferred, p)
            } else if active {
                let grad = paint::linear((bx - br, by - br), (bx + br, by + br), paint::skia(p.accent_gradient_start, alpha), paint::skia(p.accent_gradient_end, alpha));
                paint::fill(pm, &paint::circle(bx, by, br), &grad);
                p.on_primary
            } else if miss_pulse > scan::ACTIVE_EPSILON {
                paint::fill(pm, &paint::circle(bx, by, br), &paint::solid(p.urgent_coral, miss_pulse * scan::MISS_BADGE_ALPHA * alpha));
                let tinted_ground = scan::tint_over(badge_ground, p.urgent_coral, miss_pulse * scan::MISS_BADGE_ALPHA);
                let preferred = p.on_surface_variant.mix(p.urgent_coral, miss_pulse * scan::MISS_INK_MIX);
                scan::contrast_ink(tinted_ground, preferred, p)
            } else {
                p.on_surface_variant
            };
            let scan_ctx = scan::PaintCtx { palette: p, alpha, scale: s, reduced_motion: self.look.reduced_motion };
            let glyph_r = br * BADGE_GLYPH_RATIO;
            if is_biometric_scanning {
                if ignite < 1.0 - scan::ACTIVE_EPSILON {
                    draw_padlock(
                        pm,
                        bx,
                        by,
                        br * BADGE_PADLOCK_RATIO,
                        ink,
                        alpha * BADGE_PADLOCK_ALPHA * (1.0 - ignite),
                        s,
                    );
                }
                self.scan.draw_quiet_badge_dot(pm, (bx, by), glyph_r, ink, &scan_ctx);
            } else if is_matched {
                let progress = self.scan.check_progress();
                self.scan.draw_quiet_badge_dot(pm, (bx, by), glyph_r, ink, &scan_ctx);
                if progress > scan::PILL_VISIBLE_EPSILON {
                    scan::draw_progressive_check(pm, (bx, by), br * BADGE_ACTION_RATIO, progress, ink, &scan_ctx);
                }
            } else {
                match self.phase {
                    Phase::Checking => {
                        let t = if self.look.reduced_motion { 0.0 } else { self.spinner_elapsed };
                        let a0 = t * 7.0;
                        let mut pb = tiny_skia::PathBuilder::new();
                        for i in 0..=24 {
                            let a = a0 + i as f32 / 24.0 * std::f32::consts::PI * 1.4;
                            let (x, y) = (bx + glyph_r * a.cos(), by + glyph_r * a.sin());
                            if i == 0 { pb.move_to(x, y) } else { pb.line_to(x, y) }
                        }
                        let mut stroke = tiny_skia::Stroke { width: 2.2 * s, ..Default::default() };
                        stroke.line_cap = tiny_skia::LineCap::Round;
                        if let Some(path) = pb.finish() {
                            pm.stroke_path(&path, &paint::solid(ink, alpha), &stroke, tiny_skia::Transform::identity(), None);
                        }
                    }
                    Phase::Unlocking => scan::draw_progressive_check(pm, (bx, by), br * BADGE_ACTION_RATIO, 1.0, ink, &scan_ctx),
                    Phase::Idle if active => draw_arrow(pm, bx, by, br * BADGE_ACTION_RATIO, ink, alpha, s),
                    Phase::Idle => draw_padlock(pm, bx, by, br * BADGE_PADLOCK_RATIO, ink, alpha * BADGE_PADLOCK_ALPHA, s),
                }
            }
        }

        // Symbols (or placeholder).
        let field_l = px + 22.0 * s;
        let field_r = bx - br - 12.0 * s;
        let field_c = (field_l + field_r) / 2.0;
        let text_px = PASSWORD_TEXT_PX * s;
        if n == 0 && self.phase == Phase::Idle {
            let Self { fonts, text, palette, active_prompt, look, .. } = self;
            let ph_font = Font { family: &fonts.ui, size: text_px, weight: 400, tabular: false, tracking: 0.0 };
            let raw_prompt = resolve_field_prompt(active_prompt.as_ref(), look);
            let label = text.shortened_cow(raw_prompt, &ph_font, (field_r - field_l).max(0.0));
            let (_, lh) = text.measure(&label, &ph_font);
            text.draw_centered(pm, &label, &ph_font, field_c, by - lh / 2.0, palette.on_surface_variant, HINT_ALPHA * alpha);
        }
        // Laid out in device pixels from a fixed start edge (the right in
        // right-to-left languages), so typing never moves earlier symbols.
        self.draw_field_input(pm, (field_l, field_r, by), text_px, alpha, now);

        // Status line + Caps Lock.
        let mut y = py + ph + 14.0 * s;
        let checking_label = self.checking_label();
        let Self { fonts, palette, text, note, phase, keyboard, .. } = self;
        let note_font = Font { family: &fonts.ui, size: 14.0 * s, weight: 500, tabular: false, tracking: 0.0 };
        let note_room = lower_note_room(lower, design);
        if let Some((kind, raw)) = resolve_lower_status(note, *phase, checking_label) {
            let shown = text.shortened_cow(raw, &note_font, note_room);
            let (ink, text_alpha) = match kind {
                LowerStatusKind::Error => (palette.urgent_coral, alpha),
                LowerStatusKind::Info => (palette.on_surface_variant, alpha),
                LowerStatusKind::Checking => (palette.on_surface_variant, alpha * 0.8),
            };
            y += text.draw_centered(pm, &shown, &note_font, cx, y, ink, text_alpha).1 + 6.0 * s;
        }
        if keyboard.caps_lock {
            let caps = t("Caps Lock is on");
            let (cw, ch) = text.measure(caps, &note_font);
            let chip_w = cw + 34.0 * s;
            let chip_h = ch + 8.0 * s;
            let chip = paint::rounded_rect(cx - chip_w / 2.0, y, chip_w, chip_h, chip_h / 2.0);
            paint::fill(pm, &chip, &paint::solid(palette.warning_amber, 0.16 * alpha));
            paint::fill(pm, &paint::circle(cx - chip_w / 2.0 + 14.0 * s, y + chip_h / 2.0, 3.5 * s), &paint::solid(palette.warning_amber, alpha));
            text.draw(pm, caps, &note_font, cx - chip_w / 2.0 + 24.0 * s, y + 4.0 * s, palette.warning_amber, alpha);
        }
    }
}

fn avatar_path(shape: mandara_config::desktop::LockAvatarShape, cx: f32, cy: f32, r: f32) -> Option<tiny_skia::Path> {
    let side = r * 2.0;
    let (x, y) = (cx - r, cy - r);
    match shape {
        mandara_config::desktop::LockAvatarShape::Circle => paint::circle(cx, cy, r),
        mandara_config::desktop::LockAvatarShape::Squircle => mandara_core::shape::Shape::Squircle.skia_path(x, y, side, side),
        mandara_config::desktop::LockAvatarShape::RoundedSquare => paint::rounded_rect(x, y, side, side, r * 0.48),
        mandara_config::desktop::LockAvatarShape::Scalloped => mandara_core::avatar_shape::skia_path(0.0, x, y, side),
    }
}

fn line_paint(c: Color, alpha: f32) -> tiny_skia::Paint<'static> {
    paint::solid(c, alpha)
}

fn round_stroke(width: f32) -> tiny_skia::Stroke {
    tiny_skia::Stroke { width, line_cap: tiny_skia::LineCap::Round, line_join: tiny_skia::LineJoin::Round, ..Default::default() }
}

fn draw_arrow(pm: &mut PixmapMut<'_>, cx: f32, cy: f32, r: f32, c: Color, alpha: f32, s: f32) {
    let mut pb = tiny_skia::PathBuilder::new();
    pb.move_to(cx - r, cy);
    pb.line_to(cx + r, cy);
    pb.move_to(cx + r * 0.25, cy - r * 0.75);
    pb.line_to(cx + r, cy);
    pb.line_to(cx + r * 0.25, cy + r * 0.75);
    if let Some(path) = pb.finish() {
        pm.stroke_path(&path, &line_paint(c, alpha), &round_stroke(2.2 * s), tiny_skia::Transform::identity(), None);
    }
}

fn draw_padlock(pm: &mut PixmapMut<'_>, cx: f32, cy: f32, r: f32, c: Color, alpha: f32, s: f32) {
    let body_w = r * 1.7;
    let body_h = r * 1.3;
    let top = cy - body_h * 0.15;
    paint::fill(pm, &paint::rounded_rect(cx - body_w / 2.0, top, body_w, body_h, r * 0.3), &line_paint(c, alpha));
    let mut pb = tiny_skia::PathBuilder::new();
    let sr = r * 0.55;
    pb.move_to(cx - sr, top);
    pb.line_to(cx - sr, top - sr * 0.6);
    pb.cubic_to(cx - sr, top - sr * 1.9, cx + sr, top - sr * 1.9, cx + sr, top - sr * 0.6);
    pb.line_to(cx + sr, top);
    if let Some(path) = pb.finish() {
        pm.stroke_path(&path, &line_paint(c, alpha), &round_stroke(1.8 * s), tiny_skia::Transform::identity(), None);
    }
}

// ─────────────────────────── shell integration ───────────────────────────

/// Locker processes started by this shell.
#[derive(Default)]
struct Children {
    /// The real locker is running (its supervisor thread is alive).
    real: bool,
    /// A lock was asked for while the running locker was already unlocking:
    /// the session is locked again once it is gone.
    relock: bool,
    /// Whether the queued relock was requested by `lock_before_sleep()`, so
    /// the replacement locker still receives [`BEFORE_SLEEP_ENV`].
    relock_before_sleep: bool,
    /// The pid of the real locker this shell started last, so that a claim
    /// tells whose it is.
    pid: Option<u32>,
    /// The real locker was refused, and the one that holds the session
    /// instead is being looked for (see [`wait_for_winner`]): a lock asked
    /// for meanwhile is a relock.
    refused: bool,
    demo: Option<u32>,
}

static CHILDREN: Mutex<Children> = Mutex::new(Children {
    real: false,
    relock: false,
    relock_before_sleep: false,
    pid: None,
    refused: false,
    demo: None,
});

/// `$XDG_RUNTIME_DIR/mandara/relock`: exists while [`Children::relock`] is
/// set, so a shell that restarts before the unlocking locker is gone still
/// locks the session.
fn relock_flag() -> PathBuf {
    locked_marker().with_file_name("relock")
}

/// Sets [`Children::relock`] and its flag on disk.
fn set_relock(children: &mut Children, relock: bool, before_sleep: bool) {
    children.relock = relock;
    if relock {
        children.relock_before_sleep |= before_sleep;
    } else {
        children.relock_before_sleep = false;
    }
    let flag = relock_flag();
    if !relock {
        let _ = std::fs::remove_file(flag);
        return;
    }
    let written = flag.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| std::fs::write(&flag, ""));
    if let Err(err) = written {
        tracing::warn!("lock screen: a restart of the shell would forget the lock asked for ({}: {err})", flag.display());
    }
}
/// `general.lock_screen`: answer logind lock requests.
static ANSWER_LOGIND: AtomicBool = AtomicBool::new(true);
/// Confirmed state of Plasma's secure locker when running on KWin.
static PLASMA_LOCKED: AtomicBool = AtomicBool::new(false);

/// `$XDG_RUNTIME_DIR/mandara/locked`: exists while a real locker has the
/// session locked (written once the compositor confirms the lock), so the
/// shell can hold a suspend back until the screen really is locked.
pub fn locked_marker() -> PathBuf {
    dirs::runtime_dir().unwrap_or_else(mandara_config::paths::cache_dir).join("mandara").join("locked")
}

/// A real locker that was already running when this shell started (the
/// shell restarted while the session was locked; the locker has its own
/// process group and outlives it). See [`adopt`].
static ADOPTED_LOCKER: AtomicBool = AtomicBool::new(false);

/// Whether a real locker is running: one this shell started, one it found
/// at startup, or Plasma's.
pub fn is_locked() -> bool {
    #[cfg(test)]
    if testing::pretends() {
        return true;
    }
    // All read under the lock: a locker that takes over another's session
    // (see [`locker_gone`]) is watched before that one is forgotten, and
    // never seems to be neither.
    let children = CHILDREN.lock();
    PLASMA_LOCKED.load(Ordering::Relaxed) || ADOPTED_LOCKER.load(Ordering::Relaxed) || children.is_ok_and(|c| c.real)
}

fn plasma_lock_changed(locked: bool) {
    if PLASMA_LOCKED.swap(locked, Ordering::Relaxed) == locked { return; }
    let marker = locked_marker();
    if locked {
        if let Some(parent) = marker.parent() { let _ = std::fs::create_dir_all(parent); }
        if let Err(e) = std::fs::write(&marker, []) { tracing::warn!("recording confirmed Plasma lock: {e}"); }
    } else {
        let _ = std::fs::remove_file(marker);
    }
    announce(locked);
}

/// Listeners told about lock (`true`) / unlock (`false`).
static LISTENERS: Mutex<Vec<async_channel::Sender<bool>>> = Mutex::new(Vec::new());

/// A stream of lock (`true`) / unlock (`false`) transitions.
pub fn subscribe() -> async_channel::Receiver<bool> {
    let (tx, rx) = async_channel::unbounded();
    if let Ok(mut l) = LISTENERS.lock() {
        // Some come and go between two locks (the games).
        l.retain(|tx| !tx.is_closed());
        l.push(tx);
    }
    rx
}

fn tell_listeners(locked: bool) {
    if let Ok(mut l) = LISTENERS.lock() {
        l.retain(|tx| tx.try_send(locked).is_ok());
    }
}

/// A lock for tests of what follows one: nothing is locked, and no hook of
/// the person running them starts.
#[cfg(test)]
pub(crate) mod testing {
    use std::cell::Cell;

    thread_local! {
        /// Only this thread's test sees it.
        static PRETENDS: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn pretends() -> bool {
        PRETENDS.get()
    }

    pub fn pretend(locked: bool) {
        PRETENDS.set(locked);
        super::tell_listeners(locked);
    }
}

fn announce(locked: bool) {
    tell_listeners(locked);
    let event = if locked { mandara_config::power::HookEvent::Locked } else { mandara_config::power::HookEvent::Unlocked };
    mandara_services::hooks::emit(event, &[]);
}

/// Which locker the supervisor starts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum LockerKind {
    /// The configured look.
    Full,
    /// The bare look ([`MINIMAL_ENV`]): what is left when the full one
    /// keeps crashing (a wallpaper, widget or font that takes it down).
    Minimal,
}

fn locker_command(demo: bool, kind: LockerKind) -> std::process::Command {
    use std::os::unix::process::CommandExt as _;
    let mut cmd = std::process::Command::new(mandara_config::paths::self_exe());
    cmd.arg("lock");
    if demo {
        cmd.args(["--demo", "--timeout", "60"]);
    }
    if kind == LockerKind::Minimal {
        cmd.env(MINIMAL_ENV, "1");
    }
    // Never inherit a stale before-sleep hint from the environment; only
    // `lock_before_sleep()` explicitly sets it on the command it spawns.
    cmd.env_remove(BEFORE_SLEEP_ENV);
    // The lock screen is a separate process; give it the current software
    // dimming so the overlay covers it too.
    cmd.env(SOFT_ALPHA_ENV, crate::soft_brightness::current_alpha().to_string());
    // Its own process group: the locker must outlive a dying shell.
    cmd.stdin(std::process::Stdio::null()).process_group(0);
    // What only the shell knows (now playing, unread count, weather).
    look::export(&mut cmd);
    cmd
}

/// Whether a locker exit means "it crashed while the session may still be
/// locked" (signal or panic) rather than "unlocked" / "refused".
pub fn crashed(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    status.signal().is_some() || matches!(status.code(), Some(101) | Some(RELOCK_EXIT))
}

/// Starts the real locker, restarting it if it crashes (the compositor
/// keeps the session locked meanwhile). While one is running, this only
/// ends its grace period: from then on it needs the password.
pub fn lock_now() -> Result<bool, String> {
    lock_inner(None, false)
}

/// Like [`lock_now`], called from the shell's before-sleep hook so the locker
/// knows a suspend is already underway and can arm wake-triggered biometric
/// unlock before releasing logind's sleep delay inhibitor.
pub fn lock_before_sleep() -> Result<bool, String> {
    lock_inner(None, true)
}

/// Waits for `child` and, while it keeps crashing (the compositor keeps the
/// session locked meanwhile), starts another through `relaunch`. Each kind
/// of locker gets [`MAX_RESTARTS`] within [`RESTART_WINDOW`]: the full look
/// first, then, in case something in it is what crashes, the bare one.
/// Returns when a locker ends without crashing (it unlocked, or was
/// refused), when the bare one keeps crashing too, or when none can be
/// started: true when it was refused, as when another locker holds the
/// session.
fn supervise(mut child: std::process::Child, mut relaunch: impl FnMut(LockerKind) -> std::io::Result<std::process::Child>) -> bool {
    let mut kind = LockerKind::Full;
    let mut restarts: Vec<Instant> = Vec::new();
    loop {
        let status = child.wait();
        if !status.as_ref().is_ok_and(|s| crashed(*s)) {
            return status.is_ok_and(|s| !s.success());
        }
        restarts.retain(|t| t.elapsed() < RESTART_WINDOW);
        if restarts.len() >= MAX_RESTARTS {
            match kind {
                LockerKind::Full => {
                    tracing::error!("lock screen crashed {} times in a minute; falling back to the bare lock screen", restarts.len());
                    kind = LockerKind::Minimal;
                    restarts.clear();
                }
                LockerKind::Minimal => {
                    tracing::error!(
                        "the bare lock screen crashed {} times in a minute too; giving up. The session stays locked: \
                         run `mandara msg lock` from a TTY to start a new locker",
                        restarts.len()
                    );
                    return false;
                }
            }
        }
        restarts.push(Instant::now());
        tracing::warn!("lock screen exited abnormally ({status:?}); restarting it ({kind:?})");
        match relaunch(kind) {
            Ok(next) => child = next,
            Err(err) => {
                tracing::error!("restarting the lock screen: {err}");
                return false;
            }
        }
    }
}

/// The locker (`own`: this shell started it) is gone: forget it and tell
/// the listeners, and lock again if that was asked for too late to stop it
/// unlocking.
fn locker_gone(own: bool) {
    let (relock, relock_before_sleep, newer) = CHILDREN.lock().map_or((false, false, false), |mut c| {
        if own {
            c.real = false;
            c.refused = false;
            c.pid = None;
        }
        // A lock asked for between its exit and now has already started the
        // next locker: the session never stopped being locked.
        let newer = c.real || ADOPTED_LOCKER.load(Ordering::Relaxed);
        if newer {
            return (false, false, true);
        }
        // It was refused when another one runs (a `mandara lock` that was
        // waiting for the unlock, say), and the marker is that one's: the
        // session is still locked, by that one, watched from now on.
        if let Some(pid) = adopt::marker_holder() {
            // Unlocking already, its claim stays, so that a lock asked for
            // from now on comes after it, and so does a relock. Otherwise a
            // relock is answered by it.
            // The marker vouches for the pid; it may not be readable now.
            let unlocking = grace::claim_pid() == Some(pid);
            if unlocking {
                grace::revoke();
            } else {
                grace::clear();
            }
            if adopt::watch(pid) {
                if !unlocking {
                    set_relock(&mut c, false, false);
                }
                return (false, false, true);
            }
        } else {
            grace::clear();
            let _ = std::fs::remove_file(locked_marker());
        }
        // Its flag stays until the next locker runs (see [`relock_now`]), and
        // one left by a locker that couldn't be supervised stays for the next
        // shell: only a locker that runs removes it.
        (std::mem::take(&mut c.relock), std::mem::take(&mut c.relock_before_sleep), false)
    });
    if newer {
        return;
    }
    announce(false);
    if relock {
        relock_now(relock_before_sleep);
    }
}

/// Locks as was asked while a locker was unlocking. Its flag stays on disk
/// until a new locker runs, or another one holds the lock, so a shell that
/// restarts before then still locks. When the locker can't be started it
/// stays too, and the next shell tries again.
fn relock_now(before_sleep: bool) {
    match lock_inner(None, before_sleep) {
        // Held while the flag goes, or a relock asked for in between would
        // lose its own.
        Ok(_) => {
            if let Ok(c) = CHILDREN.lock()
                && !c.relock
            {
                let _ = std::fs::remove_file(relock_flag());
            }
        }
        Err(err) => tracing::error!("lock screen: {err}"),
    }
}

/// Like [`lock_now`]; input within `grace` of the lock unlocks without a
/// password (automatic idle locks, `idle.lock_grace_s`).
pub fn lock_with_grace(grace: Option<Duration>) -> Result<bool, String> {
    lock_inner(grace, false)
}

fn lock_inner(grace: Option<Duration>, before_sleep: bool) -> Result<bool, String> {
    if mandara_compositor::detect() == Some(mandara_compositor::CompositorKind::KWin) {
        if mandara_services::sleep::dry_run() { return Ok(false); }
        let started = mandara_services::plasma_lock::lock()?;
        plasma_lock_changed(true);
        return Ok(started);
    }
    let mut children = CHILDREN.lock().map_err(|e| e.to_string())?;
    if grace.is_none() && !mandara_services::sleep::dry_run() && grace::revoke() {
        // Too late to stop it: lock again once it is gone. Until then the
        // session doesn't count as locked, so a suspend waits. One this
        // shell didn't start (`mandara lock` run by hand or by an idle
        // daemon) is watched from now on, so that its end is seen too.
        // The claim says whose it is: this shell's locker's, unless that one
        // was refused, when it is the one holding the session instead. Before
        // its pid is in it, only the refusal tells.
        let own_claim = grace::claim_pid().map_or(!children.refused, |pid| Some(pid) == children.pid);
        let ours = (children.real && own_claim) || ADOPTED_LOCKER.load(Ordering::Relaxed);
        let outgoing = if ours { None } else { adopt::marker_locker().or_else(grace::claimant) };
        // Without a watch (no pidfds off Linux) it goes on as before.
        // On disk before the marker goes: a shell that restarts in between
        // finds one or the other.
        if ours || outgoing.is_some_and(adopt::watch) {
            set_relock(&mut children, true, before_sleep);
            let _ = std::fs::remove_file(locked_marker());
            return Ok(true);
        }
    }
    // A lock already follows the one that is unlocking; a second locker now
    // would only be refused, or take that lock for itself.
    if children.relock && (children.real || ADOPTED_LOCKER.load(Ordering::Relaxed)) {
        children.relock_before_sleep |= before_sleep;
        return Ok(true);
    }
    // This shell's locker was refused, and the one holding the session
    // instead is still being looked for: the lock comes once that is known,
    // from that one or from a new one (see [`locker_gone`]), instead of being
    // taken for already answered.
    if children.real && children.refused {
        set_relock(&mut children, true, before_sleep);
        return Ok(true);
    }
    if children.real {
        return Ok(false);
    }
    if mandara_services::sleep::dry_run() {
        tracing::info!("dry run: lock the screen (grace {grace:?})");
        return Ok(false);
    }
    // One this shell did not start (before a shell restart, or by hand): a
    // second would only be refused, and its exit would remove the marker.
    if adopt::marker_locker().is_some() {
        return Ok(false);
    }
    let mut command = locker_command(false, LockerKind::Full);
    // Whatever a locker that died left behind: nobody alive is in the marker,
    // and a suspend would take it for this lock.
    grace::clear();
    let _ = std::fs::remove_file(locked_marker());
    if let Some(length) = grace {
        grace::grant(&mut command, length);
    }
    if before_sleep {
        command.env(BEFORE_SLEEP_ENV, "1");
    }
    let child = command.spawn().map_err(|e| format!("{}: {e}", t("Could not start the lock screen")))?;
    children.real = true;
    children.pid = Some(child.id());
    // A relock this lock answers is forgotten on disk only once its
    // supervisor runs (below): until then a restart must still lock.
    children.relock_before_sleep = false;
    let relock_pending = std::mem::take(&mut children.relock) || relock_flag().exists();
    drop(children);
    announce(true);
    // The supervisor thread takes the child from this slot. If the thread
    // cannot be started, the child is still here to be stopped, so a failed
    // spawn never leaves a locker nobody waits for (and `real` stuck on).
    let slot = Arc::new(Mutex::new(Some(child)));
    let handoff = Arc::clone(&slot);
    let spawned = std::thread::Builder::new().name("mandara-lock-supervisor".into()).spawn(move || {
        let child = handoff.lock().unwrap_or_else(PoisonError::into_inner).take();
        let refused = child.is_some_and(|child| {
            supervise(child, |kind| {
                // It crashed instead of unlocking; the next one has no grace.
                let mut c = CHILDREN.lock().ok();
                if let Some(c) = c.as_mut() {
                    set_relock(c, false, false);
                    grace::clear();
                }
                let next = locker_command(false, kind).spawn();
                if let (Some(c), Ok(next)) = (c.as_mut(), &next) {
                    c.pid = Some(next.id());
                }
                next
            })
        });
        if refused {
            if let Ok(mut c) = CHILDREN.lock() {
                c.refused = true;
            }
            wait_for_winner();
        }
        locker_gone(true);
    });
    if let Err(err) = spawned {
        if let Some(mut child) = slot.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // A relock it answered stays on disk: the next shell tries again.
        locker_gone(true);
        return Err(format!("{}: {err}", t("Could not start the lock screen")));
    }
    // Unless a newer one was asked for meanwhile.
    if relock_pending
        && let Ok(c) = CHILDREN.lock()
        && !c.relock
    {
        let _ = std::fs::remove_file(relock_flag());
    }
    Ok(true)
}

fn start_demo() -> Result<u32, String> {
    stop_demo();
    let mut child = locker_command(true, LockerKind::Full).spawn().map_err(|e| format!("{}: {e}", t("Could not start the lock screen")))?;
    let pid = child.id();
    CHILDREN.lock().map_err(|e| e.to_string())?.demo = Some(pid);
    let _ = std::thread::Builder::new().name("mandara-lock-demo".into()).spawn(move || {
        let _ = child.wait();
        if let Ok(mut c) = CHILDREN.lock()
            && c.demo == Some(pid)
        {
            c.demo = None;
        }
    });
    Ok(pid)
}

/// Closes a running demo (never touches the real locker).
fn stop_demo() -> bool {
    let pid = CHILDREN.lock().ok().and_then(|mut c| c.demo.take());
    if let Some(pid) = pid {
        // SAFETY: plain kill(2) on a child we spawned (reaped by its thread).
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        return true;
    }
    false
}

/// Shell startup: takes over what a shell before it left running, a locker
/// and a lock asked for while that locker was unlocking.
pub fn recover() {
    adopt::adopt_running_locker();
    // Asked again: the locker is watched if it still runs, and the session
    // is locked if it doesn't.
    if relock_flag().exists() {
        relock_now(false);
    }
}

/// Shell startup: answer logind lock requests while `general.lock_screen`.
pub fn init(cx: &mut gpui::App) {
    look::init(cx);
    recover();
    if mandara_compositor::detect() == Some(mandara_compositor::CompositorKind::KWin) {
        mandara_services::plasma_lock::watch(plasma_lock_changed);
    }
    let store = crate::state::config(cx);
    ANSWER_LOGIND.store(store.read(cx).get().general.lock_screen, Ordering::Relaxed);
    cx.observe(&store, |store, cx| ANSWER_LOGIND.store(store.read(cx).get().general.lock_screen, Ordering::Relaxed)).detach();
    mandara_services::logind::watch_lock_requests(|| {
        if ANSWER_LOGIND.load(Ordering::Relaxed)
            && let Err(err) = lock_now()
        {
            tracing::error!("lock screen: {err}");
        }
    });
}

/// `lock [--demo | --stop-demo]`.
pub fn register(r: &mut PluginRegistry) {
    r.command(
        "lock",
        CommandSpec::new("lock", tk("Lock the screen (--demo previews it without locking; --stop-demo closes the preview)"), |a, _| match a.get(0) {
            Some("--demo") => Ok(json!({ "demo": true, "pid": start_demo()? })),
            Some("--stop-demo") => Ok(json!({ "demo": false, "stopped": stop_demo() })),
            _ => Ok(json!({ "locked": true, "started": lock_now()? })),
        })
        .arg(ArgSpec::optional("mode", ArgKind::Enum, tk("--demo shows the lock screen as a harmless preview")).choices(&["--demo", "--stop-demo"]))
        .example("lock")
        .example("lock --demo"),
    );
}

#[cfg(test)]
mod tests {
    use super::pam::{Conversation, Prompt};
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct Accept;
    impl Authenticator for Accept {
        fn authenticate(&mut self, _: &str, conv: &mut dyn Conversation) -> AuthResult {
            let password = match conv.answer(Prompt::Secret("Password: ")) {
                Ok(Some(pw)) => pw,
                _ => return AuthResult { ok: false, error: Some("cancelled".into()), messages: Vec::new() },
            };
            AuthResult { ok: password.as_str() == "open sesame", error: Some("nope".into()), messages: vec![("Account locked for 10 minutes".into(), true)] }
        }
    }

    /// A PAM module that never answers, until `release` is set.
    struct Hang(Arc<AtomicBool>);
    impl Authenticator for Hang {
        fn authenticate(&mut self, _: &str, _conv: &mut dyn Conversation) -> AuthResult {
            while !self.0.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(1));
            }
            AuthResult { ok: false, error: None, messages: Vec::new() }
        }
    }

    /// A PAM module that takes its worker thread down.
    struct Crash;
    impl Authenticator for Crash {
        fn authenticate(&mut self, _: &str, _conv: &mut dyn Conversation) -> AuthResult {
            panic!("the PAM module crashed (expected by the test)");
        }
    }

    /// A screen whose first password check hangs until `release` is set and
    /// whose later ones (on a fresh worker) are [`Accept`]ed.
    fn screen_that_hangs_once(demo: bool, release: &Arc<AtomicBool>) -> LockScreen {
        let (release, made) = (Arc::clone(release), Arc::new(AtomicUsize::new(0)));
        screen_with(demo, move || -> Box<dyn Authenticator> {
            if made.fetch_add(1, Ordering::Relaxed) == 0 { Box::new(Hang(Arc::clone(&release))) } else { Box::new(Accept) }
        })
    }

    /// The symbol seed of every test screen, so the shapes never depend on
    /// the clock a test happens to start at.
    const TEST_SYMBOL_SEED: u64 = 0x5EED_5AFE_AB1E_0001;

    fn screen(demo: bool) -> LockScreen {
        screen_with(demo, || Box::new(Accept))
    }

    /// A test screen whose password checks run `make`'s authenticators.
    fn screen_with(demo: bool, make: impl Fn() -> Box<dyn Authenticator> + Send + Sync + 'static) -> LockScreen {
        let user = PasswdEntry { name: "amira".into(), display: "Amira Said".into(), home: PathBuf::from("/nonexistent") };
        let mut s = LockScreen::new(
            demo,
            mandara_theme::engine::default_palette(true),
            Fonts { display: "Inter".into(), ui: "Inter".into(), arabic: "Alexandria".into(), fallbacks: Vec::new() },
            true,
            user,
            AuthWorker::new(make),
            None,
            None,
        );
        s.symbol_seed = TEST_SYMBOL_SEED;
        s
    }

    /// Meridian's dark text has no card behind it: over any wallpaper, a
    /// black one or one that is dark on one side only, the ink of the hint
    /// (the faintest line) keeps its contrast.
    #[test]
    fn meridian_text_reads_over_dark_wallpapers() {
        let picture = |left: &str, right: &str| {
            let mut pm = Pixmap::new(320, 180).unwrap();
            pm.fill(paint::skia(Color::hex(left), 1.0));
            pm.fill_rect(tiny_skia::Rect::from_xywh(160.0, 0.0, 160.0, 180.0).unwrap(), &paint::solid(Color::hex(right), 1.0), tiny_skia::Transform::identity(), None);
            pm
        };
        for (left, right) in [("#000000", "#000000"), ("#ffe8d0", "#241433"), ("#7a3b52", "#101820"), ("#f6f2ea", "#f6f2ea")] {
            let mut s = screen(false);
            let mut look = look::LockLook::default();
            look.cfg.design = mandara_config::desktop::LockDesign::Meridian;
            s.set_look(look, None);
            s.wallpaper = Some(picture(left, right));
            let hint = s.palette.on_surface_variant;
            let ink = hint.to_srgba();
            let pm = s.background(640, 360).clone();
            for (x, y) in [(60, 215), (320, 215), (600, 215), (320, 20), (320, 345)] {
                let c = pm.pixel(x, y).unwrap();
                // The hint is drawn see-through; blend it in sRGB as painted.
                let mix = |ink: f32, under: u8| ink * HINT_ALPHA + f32::from(under) / 255.0 * (1.0 - HINT_ALPHA);
                let ground = Color::from_rgba8(c.red(), c.green(), c.blue(), 255);
                let to8 = |v: f32| (v * 255.0).round() as u8;
                let text = Color::from_rgba8(to8(mix(ink.red, c.red())), to8(mix(ink.green, c.green())), to8(mix(ink.blue, c.blue())), 255);
                let contrast = text.contrast_ratio(ground);
                assert!(contrast >= 4.5, "{left} to {right} at {x},{y}: {contrast:.2}");
            }
        }
    }

    /// Pins what the wall clock would change between two frames: a fixed
    /// clock face and no date, so frames compare pixel for pixel even
    /// across a minute or midnight.
    fn still_face(s: &mut LockScreen) {
        s.look.time_pattern = "12:00".into();
        s.look.custom_time = true;
        s.look.cfg.show_date = false;
    }

    /// A moment after every pop, morph and fade so far is over (they start at the
    /// real time of each key press, however slowly the test runs).
    fn settled() -> Instant {
        let hold = Duration::from_millis(u64::from(mandara_config::desktop::defaults::LOCK_SHAPE_HOLD_MS));
        Instant::now() + symbols::POP.max(symbols::FADE).max(hold + symbols::MORPH) + Duration::from_millis(100)
    }

    #[test]
    fn software_dimming_darkens_the_lock_frame() {
        let mut s = screen(false);
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        let bright = frame(&mut s, 1.0, settled());
        s.set_soft_alpha(0.5);
        let dim = frame(&mut s, 1.0, settled());
        let light = |pm: &tiny_skia::Pixmap| -> u64 { pm.pixels().iter().map(|p| u64::from(p.red()) + u64::from(p.green()) + u64::from(p.blue())).sum() };
        assert!(light(&dim) < light(&bright), "the overlay must darken the lock screen");
        assert_eq!(dim.pixels()[0].alpha(), bright.pixels()[0].alpha(), "the lock surface stays opaque");
    }

    fn type_text(s: &mut LockScreen, text: &str) {
        for c in text.chars() {
            s.key(KeyInput { keysym: c as u32, utf8: c.to_string(), ctrl: false, alt: false });
        }
    }

    fn press(s: &mut LockScreen, keysym: u32) {
        s.key(KeyInput { keysym, utf8: String::new(), ctrl: false, alt: false });
    }

    fn settle(s: &mut LockScreen) -> AppControl {
        let mut now = Instant::now();
        for _ in 0..2000 {
            now += Duration::from_millis(8);
            let c = s.update(now);
            if c != AppControl::Continue || (s.phase != Phase::Checking && !s.animating) {
                return c;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        AppControl::Continue
    }

    #[test]
    fn pending_widget_work_keeps_the_lock_loop_responsive_after_animation() {
        let mut screen = screen(true);
        screen.animating = false;
        let now = Instant::now();
        screen.deadline = Some(now);
        let cfg = mandara_config::preauth::Widgets { items: vec![mandara_config::desktop_widgets::DesktopWidget::default()], ..Default::default() };
        screen.widgets.update(&cfg, (640, 360), &crate::backdrop::paint::FontNames::default(), &screen.palette, true, false);
        assert!(screen.widgets.pending());
        assert_eq!(screen.next_wakeup(now), ANIMATION_TICK);
        screen.widgets.clear();
        assert_eq!(screen.next_wakeup(now), Duration::ZERO);
        screen.animating = true;
        assert_eq!(screen.next_wakeup(now), ANIMATION_TICK);
    }

    #[test]
    fn initials_take_the_first_and_last_names() {
        assert_eq!(initials("Layla Nour"), "LN");
    }

    #[test]
    fn wrong_password_shakes_and_shows_the_module_message() {
        let mut s = screen(false);
        type_text(&mut s, "guess");
        assert_eq!(s.typed.len(), 5);
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        assert!(s.password.is_empty(), "the password leaves the UI on submit");
        assert_eq!(settle(&mut s), AppControl::Continue);
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.note, Some(Note::Error("Account locked for 10 minutes".into())));
        assert_eq!(s.attempts, 1);
    }

    #[test]
    fn right_password_unlocks_after_the_exit_animation() {
        let mut s = screen(false);
        type_text(&mut s, "open sesame");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    #[test]
    fn editing_keys() {
        let mut s = screen(false);
        type_text(&mut s, "abc");
        press(&mut s, keys::BACKSPACE);
        assert_eq!(s.password.as_str(), "ab");
        s.key(KeyInput { keysym: keys::BACKSPACE, utf8: String::new(), ctrl: true, alt: false });
        assert!(s.password.is_empty() && s.typed.is_empty());
        // Empty submit nudges instead of calling PAM.
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Idle);
        assert!(matches!(s.note, Some(Note::Info(_))));
        // Escape clears on a real lock but never exits.
        type_text(&mut s, "xy");
        press(&mut s, keys::ESCAPE);
        assert!(s.password.is_empty());
        assert_eq!(s.update(Instant::now()), AppControl::Continue);
    }

    #[test]
    fn a_hung_password_check_times_out_and_the_next_one_works() {
        let release = Arc::new(AtomicBool::new(false));
        let mut s = screen_that_hangs_once(false, &release);
        type_text(&mut s, "guess");
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        let since = s.checking_since.expect("the check started");
        // Just short of the limit it is still waited for.
        assert_eq!(s.update(since + AUTH_TIMEOUT - Duration::from_millis(1)), AppControl::Continue);
        assert_eq!(s.phase, Phase::Checking);
        // At the limit the lock screen gives up on it and says why.
        assert_eq!(s.update(since + AUTH_TIMEOUT), AppControl::Continue);
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.note, Some(Note::Error(t("The password check took too long — try again").into())));
        assert!(s.checking_since.is_none() && s.typed.is_empty());
        // The abandoned attempt never delivers a late answer; a fresh worker
        // takes the next one.
        release.store(true, Ordering::Relaxed);
        type_text(&mut s, "open sesame");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    #[test]
    fn escape_cancels_a_password_check_that_never_ends() {
        let release = Arc::new(AtomicBool::new(false));
        let mut s = screen_that_hangs_once(false, &release);
        type_text(&mut s, "guess");
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        // Other keys wait for the answer; Escape leaves, on a real lock too.
        type_text(&mut s, "x");
        assert_eq!(s.phase, Phase::Checking);
        press(&mut s, keys::ESCAPE);
        assert_eq!(s.phase, Phase::Idle);
        assert!(s.note.is_none() && s.checking_since.is_none());
        assert_eq!(s.update(Instant::now()), AppControl::Continue, "a real lock never exits");
        release.store(true, Ordering::Relaxed);
        type_text(&mut s, "open sesame");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    #[test]
    fn escape_during_a_demo_password_check_closes_the_demo() {
        let release = Arc::new(AtomicBool::new(false));
        let mut s = screen_that_hangs_once(true, &release);
        type_text(&mut s, "guess");
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        press(&mut s, keys::ESCAPE);
        assert_eq!(s.update(Instant::now() + Duration::from_millis(1)), AppControl::Exit);
        release.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_password_check_whose_worker_dies_is_reported_and_replaced() {
        let made = Arc::new(AtomicUsize::new(0));
        let mut s = screen_with(false, move || -> Box<dyn Authenticator> {
            if made.fetch_add(1, Ordering::Relaxed) == 0 { Box::new(Crash) } else { Box::new(Accept) }
        });
        type_text(&mut s, "guess");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Continue);
        assert_eq!(s.phase, Phase::Idle, "the lock screen does not wait for an answer that cannot come");
        assert_eq!(s.note, Some(Note::Error(t("The password check failed — try again").into())));
        type_text(&mut s, "open sesame");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    #[test]
    fn the_typed_password_buffer_is_wiped_whole() {
        let mut s = screen(false);
        type_text(&mut s, "secret");
        press(&mut s, keys::BACKSPACE);
        press(&mut s, keys::BACKSPACE);
        s.key(KeyInput { keysym: keys::BACKSPACE, utf8: String::new(), ctrl: true, alt: false });
        assert!(s.password.is_empty());
        // SAFETY: reading the buffer's own spare capacity, which a wipe of
        // only the live bytes would leave with the backspaced characters.
        let spare = unsafe { std::slice::from_raw_parts(s.password.as_ptr(), s.password.capacity()) };
        assert!(spare.iter().all(|b| *b == 0), "a deleted character survived in the buffer");
    }

    #[test]
    fn demo_escape_exits() {
        let mut s = screen(true);
        press(&mut s, keys::ESCAPE);
        assert_eq!(s.update(Instant::now() + Duration::from_millis(1)), AppControl::Exit);
    }

    fn pump_until(s: &mut LockScreen, mut cond: impl FnMut(&LockScreen) -> bool) {
        let mut now = Instant::now();
        for _ in 0..2000 {
            now += Duration::from_millis(8);
            let _ = s.update(now);
            if cond(s) {
                return;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        panic!("condition did not become true within timeout (phase={:?}, note={:?}, prompt={:?})", s.phase, s.note, s.active_prompt);
    }

    struct BiometricThenPassword {
        release_scan: Arc<AtomicBool>,
        scan_succeeds: bool,
        password_attempts: Arc<AtomicUsize>,
    }

    impl Authenticator for BiometricThenPassword {
        fn authenticate(&mut self, _: &str, conv: &mut dyn Conversation) -> AuthResult {
            if conv.answer(Prompt::Info("Look at the camera")).is_err() {
                return AuthResult { ok: false, error: None, messages: Vec::new() };
            }
            while !self.release_scan.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
            if self.scan_succeeds {
                return AuthResult { ok: true, error: None, messages: Vec::new() };
            }
            if conv.answer(Prompt::Error("Face not recognized")).is_err() {
                return AuthResult { ok: false, error: None, messages: Vec::new() };
            }
            self.password_attempts.fetch_add(1, Ordering::AcqRel);
            match conv.answer(Prompt::Secret("Password: ")) {
                Ok(Some(pw)) if pw.as_str() == "open sesame" => AuthResult { ok: true, error: None, messages: Vec::new() },
                Ok(_) => AuthResult { ok: false, error: Some(t("Wrong password").into()), messages: Vec::new() },
                Err(()) => AuthResult { ok: false, error: None, messages: Vec::new() },
            }
        }
    }

    #[test]
    fn live_pam_messages_update_the_lock_screen_while_checking() {
        let release = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&release);
        let attempts = Arc::new(AtomicUsize::new(0));
        let a = Arc::clone(&attempts);
        let mut s = screen_with(false, move || {
            Box::new(BiometricThenPassword { release_scan: Arc::clone(&r), scan_succeeds: true, password_attempts: Arc::clone(&a) })
        });
        s.start_passwordless();
        assert_eq!(s.phase, Phase::Checking);
        pump_until(&mut s, |s| s.note == Some(Note::Info("Look at the camera".into())));
        assert_eq!(s.phase, Phase::Checking);
        release.store(true, Ordering::Release);
        assert_eq!(settle(&mut s), AppControl::Unlock);
        assert_eq!(attempts.load(Ordering::Acquire), 0);
    }

    #[test]
    fn biometric_miss_hands_over_to_password_field_without_burning_dummy_attempt() {
        let release = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&release);
        let attempts = Arc::new(AtomicUsize::new(0));
        let a = Arc::clone(&attempts);
        let mut s = screen_with(false, move || {
            Box::new(BiometricThenPassword { release_scan: Arc::clone(&r), scan_succeeds: false, password_attempts: Arc::clone(&a) })
        });
        s.start_passwordless();
        pump_until(&mut s, |s| s.active_prompt.is_some());
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.field_prompt(), "Password");
        assert!(s.is_secret_input());
        assert_eq!(s.note, Some(Note::Error("Face not recognized".into())));
        assert_eq!(attempts.load(Ordering::Acquire), 1);

        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Idle);
        assert!(s.active_prompt.is_some());
        assert_eq!(s.note, Some(Note::Info(t("Type your password").into())));

        type_text(&mut s, "open sesame");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
        assert_eq!(attempts.load(Ordering::Acquire), 1);
    }

    #[test]
    fn biometric_miss_then_wrong_password_reports_wrong_password() {
        let release = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&release);
        let attempts = Arc::new(AtomicUsize::new(0));
        let a = Arc::clone(&attempts);
        let mut s = screen_with(false, move || {
            Box::new(BiometricThenPassword { release_scan: Arc::clone(&r), scan_succeeds: false, password_attempts: Arc::clone(&a) })
        });
        s.start_passwordless();
        pump_until(&mut s, |s| s.active_prompt.is_some());
        assert_eq!(s.note, Some(Note::Error("Face not recognized".into())));

        type_text(&mut s, "wrong");
        press(&mut s, keys::RETURN);
        pump_until(&mut s, |s| s.phase == Phase::Idle);
        assert_eq!(s.note, Some(Note::Error(t("Wrong password").into())));
        assert!(s.active_prompt.is_none());
    }

    struct HungBiometricAcceptsLate {
        release: Arc<AtomicBool>,
        finished: Arc<AtomicBool>,
    }

    impl Authenticator for HungBiometricAcceptsLate {
        fn authenticate(&mut self, _: &str, conv: &mut dyn Conversation) -> AuthResult {
            let _ = conv.answer(Prompt::Info("Look at the camera"));
            while !self.release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.finished.store(true, Ordering::Release);
            AuthResult { ok: true, error: None, messages: Vec::new() }
        }
    }

    #[test]
    fn typing_during_hung_passwordless_scan_cancels_and_keeps_every_keystroke() {
        let release = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&release);
        let f = Arc::clone(&finished);
        let made = Arc::new(AtomicUsize::new(0));
        let mut s = screen_with(false, move || -> Box<dyn Authenticator> {
            if made.fetch_add(1, Ordering::AcqRel) == 0 {
                Box::new(HungBiometricAcceptsLate { release: Arc::clone(&r), finished: Arc::clone(&f) })
            } else {
                Box::new(Accept)
            }
        });
        s.start_passwordless();
        pump_until(&mut s, |s| s.note == Some(Note::Info("Look at the camera".into())));

        s.key(KeyInput { keysym: keys::SHIFT_L, utf8: String::new(), ctrl: false, alt: false });
        assert_eq!(s.phase, Phase::Checking);

        type_text(&mut s, "o");
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.password.as_str(), "o");
        assert!(s.note.is_none());

        release.store(true, Ordering::Release);
        let start = Instant::now();
        while !finished.load(Ordering::Acquire) {
            assert!(start.elapsed() < Duration::from_secs(2), "abandoned biometric worker did not finish");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(s.update(Instant::now()), AppControl::Continue);
        assert_eq!(s.phase, Phase::Idle);

        type_text(&mut s, "pen sesame");
        assert_eq!(s.password.as_str(), "open sesame");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    struct PasswordThenVisibleOtp;
    impl Authenticator for PasswordThenVisibleOtp {
        fn authenticate(&mut self, _: &str, conv: &mut dyn Conversation) -> AuthResult {
            let Ok(Some(pw)) = conv.answer(Prompt::Secret("Password: ")) else {
                return AuthResult { ok: false, error: None, messages: Vec::new() };
            };
            if pw.as_str() != "open sesame" {
                return AuthResult { ok: false, error: Some(t("Wrong password").into()), messages: Vec::new() };
            }
            let _ = conv.answer(Prompt::Info("Enter your 6-digit code"));
            let Ok(Some(otp)) = conv.answer(Prompt::Visible("Verification code: ")) else {
                return AuthResult { ok: false, error: None, messages: Vec::new() };
            };
            AuthResult { ok: otp.as_str() == "654321", error: Some(t("Wrong password").into()), messages: Vec::new() }
        }
    }

    #[test]
    fn multi_step_password_then_visible_otp_renders_and_unlocks() {
        let mut s = screen_with(false, || Box::new(PasswordThenVisibleOtp));
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        type_text(&mut s, "open sesame");
        press(&mut s, keys::RETURN);
        pump_until(&mut s, |s| s.active_prompt.is_some());
        assert_eq!(s.phase, Phase::Idle);
        assert!(!s.is_secret_input());
        assert_eq!(s.field_prompt(), "Verification code");
        assert_eq!(s.note, Some(Note::Info("Enter your 6-digit code".into())));

        type_text(&mut s, "654321");
        s.morph.snap_to_target();
        s.spin.snap_to_target();
        let after_type = Instant::now();
        s.update(after_type);
        assert!(!s.animating, "typing into a visible prompt should not spin symbol animations");
        assert!(s.next_wakeup(after_type) > ANIMATION_TICK);

        let long_note = "Please check your authenticator device and enter the full verification code shown on screen before continuing";
        s.note = Some(Note::Info(long_note.into()));
        let long_visible: String = "0123456789".repeat(20);
        s.password = Zeroizing::new(long_visible);
        let designs = [
            mandara_config::desktop::LockDesign::Mandara,
            mandara_config::desktop::LockDesign::MaterialYou,
            mandara_config::desktop::LockDesign::MidnightCard,
            mandara_config::desktop::LockDesign::Ghostline,
            mandara_config::desktop::LockDesign::ChromeHalo,
            mandara_config::desktop::LockDesign::Meridian,
        ];
        for rtl in [false, true] {
            s.rtl = rtl;
            for design in designs {
                let mut look = look::LockLook::default();
                look.cfg.design = design;
                s.set_look(look, None);
                let rendered = frame(&mut s, 1.0, settled());
                assert!(rendered.width() > 0);
            }
        }
        s.rtl = false;
        s.password = Zeroizing::new("654321".into());

        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    struct PromptCancelRecorder {
        cancelled: Arc<AtomicBool>,
    }

    impl Authenticator for PromptCancelRecorder {
        fn authenticate(&mut self, _: &str, conv: &mut dyn Conversation) -> AuthResult {
            if conv.answer(Prompt::Secret("Verification code: ")).is_err() {
                self.cancelled.store(true, Ordering::Release);
            }
            AuthResult { ok: false, error: None, messages: Vec::new() }
        }
    }

    #[test]
    fn escape_cancels_active_pam_prompt_and_wipes_typed_buffer() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        let mut s = screen_with(false, move || Box::new(PromptCancelRecorder { cancelled: Arc::clone(&flag) }));
        s.start_passwordless();
        pump_until(&mut s, |s| s.active_prompt.is_some());
        type_text(&mut s, "123456");
        press(&mut s, keys::ESCAPE);
        assert_eq!(s.phase, Phase::Idle);
        assert!(s.active_prompt.is_none());
        assert!(s.password.is_empty());
        let spare = unsafe { std::slice::from_raw_parts(s.password.as_ptr(), s.password.capacity()) };
        assert!(spare.iter().all(|b| *b == 0), "cancelled prompt input survived in buffer");
        let start = Instant::now();
        while !cancelled.load(Ordering::Acquire) {
            assert!(start.elapsed() < Duration::from_secs(2), "PAM prompt did not receive cancel");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    struct PromptThenHang {
        cancelled: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }

    impl Authenticator for PromptThenHang {
        fn authenticate(&mut self, _: &str, conv: &mut dyn Conversation) -> AuthResult {
            let Ok(Some(_)) = conv.answer(Prompt::Secret("Password: ")) else {
                self.cancelled.store(true, Ordering::Release);
                return AuthResult { ok: false, error: None, messages: Vec::new() };
            };
            while !self.release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
            AuthResult { ok: false, error: None, messages: Vec::new() }
        }
    }

    #[test]
    fn waiting_at_pam_prompt_does_not_time_out_until_submitted() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let c = Arc::clone(&cancelled);
        let r = Arc::clone(&release);
        let mut s = screen_with(false, move || Box::new(PromptThenHang { cancelled: Arc::clone(&c), release: Arc::clone(&r) }));
        s.reveal.snap_to(1.0);
        still_face(&mut s);

        s.start_passwordless();
        pump_until(&mut s, |s| s.active_prompt.is_some());
        assert_eq!(settle(&mut s), AppControl::Continue);
        let deadline = s.prompt_deadline.expect("prompt idle deadline is set");
        let mid = Instant::now() + AUTH_TIMEOUT + AUTH_TIMEOUT;
        assert!(mid < deadline, "prompt idle timeout must outlast the check timeout");
        assert_eq!(s.update(mid), AppControl::Continue);
        assert!(s.active_prompt.is_some(), "prompt must stay open before the 2-minute idle limit");
        assert!(!s.animating, "waiting at a PAM prompt must not spin");
        let before_deadline = deadline - Duration::from_millis(250);
        assert!(s.next_wakeup(before_deadline) <= Duration::from_millis(250), "wakeup must fire at the prompt idle deadline");
        assert_eq!(s.next_wakeup(deadline), Duration::ZERO);

        // A key press resets the 2-minute idle timer.
        s.prompt_deadline = Some(Instant::now() + Duration::from_secs(5));
        type_text(&mut s, "1");
        let refreshed = s.prompt_deadline.expect("typing keeps the prompt deadline set");
        assert!(refreshed > Instant::now() + PROMPT_IDLE_TIMEOUT - Duration::from_secs(5));

        // A key that arrives after the deadline, before the update that
        // notices it, ends the prompt instead of reviving it.
        s.prompt_deadline = Some(Instant::now());
        type_text(&mut s, "2");
        assert!(s.active_prompt.is_none() && s.prompt_deadline.is_none());
        assert!(s.password.is_empty(), "the late key answers nothing");
        s.start_passwordless();
        pump_until(&mut s, |s| s.active_prompt.is_some());
        type_text(&mut s, "1");
        let refreshed = s.prompt_deadline.expect("typing keeps the prompt deadline set");

        // Two minutes without a key press abandons the prompt, wipes input and
        // returns to the normal password field.
        assert_eq!(s.update(refreshed), AppControl::Continue);
        assert_eq!(s.phase, Phase::Idle);
        assert!(s.active_prompt.is_none());
        assert!(s.prompt_deadline.is_none());
        assert!(s.note.is_none());
        assert!(s.password.is_empty());
        let spare = unsafe { std::slice::from_raw_parts(s.password.as_ptr(), s.password.capacity()) };
        assert!(spare.iter().all(|b| *b == 0), "timed-out prompt input survived in buffer");
        let wait_start = Instant::now();
        while !cancelled.load(Ordering::Acquire) {
            assert!(wait_start.elapsed() < Duration::from_secs(2), "timed-out PAM prompt did not unblock");
            std::thread::sleep(Duration::from_millis(2));
        }

        // Submitting an answer switches from the 2-minute idle timeout to the
        // 30-second check timeout.
        s.start_passwordless();
        pump_until(&mut s, |s| s.active_prompt.is_some());
        type_text(&mut s, "secret");
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        assert!(s.prompt_deadline.is_none(), "prompt idle deadline clears once submitted");
        let since = s.checking_since.expect("timeout clock starts on response submit");
        assert_eq!(s.update(since + AUTH_TIMEOUT), AppControl::Continue);
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.note, Some(Note::Error(t("The password check took too long — try again").into())));
        release.store(true, Ordering::Release);
    }

    struct CountingPam(Arc<AtomicUsize>);
    impl Authenticator for CountingPam {
        fn authenticate(&mut self, _: &str, _conv: &mut dyn Conversation) -> AuthResult {
            self.0.fetch_add(1, Ordering::AcqRel);
            AuthResult { ok: false, error: None, messages: Vec::new() }
        }
    }

    #[test]
    fn empty_enter_in_default_mode_never_calls_pam() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let mut s = screen_with(false, move || Box::new(CountingPam(Arc::clone(&c))));
        assert_eq!(s.look.cfg.biometric_trigger, LockBiometricTrigger::Off);
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.note, Some(Note::Info(t("Type your password").into())));
        // Wake signals also do nothing when trigger mode is Off.
        let now = Instant::now();
        s.on_wake_event(wake::WakeEvent::Suspend, now);
        s.on_wake_event(wake::WakeEvent::Resume, now + Duration::from_secs(5));
        s.on_wake_event(wake::WakeEvent::DisplayOff, now + Duration::from_secs(6));
        s.on_wake_event(wake::WakeEvent::DisplayOn, now + Duration::from_secs(10));
        assert_eq!(s.phase, Phase::Idle);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(calls.load(Ordering::Acquire), 0);
    }

    #[test]
    fn on_enter_mode_triggers_passwordless_on_empty_enter_and_ignores_wake() {
        let release = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&release);
        let password_attempts = Arc::new(AtomicUsize::new(0));
        let p = Arc::clone(&password_attempts);
        let mut s = screen_with(false, move || {
            Box::new(BiometricThenPassword {
                release_scan: Arc::clone(&r),
                scan_succeeds: true,
                password_attempts: Arc::clone(&p),
            })
        });
        s.look.cfg.biometric_trigger = LockBiometricTrigger::OnEnter;

        // Wake events never trigger in OnEnter mode.
        let now = Instant::now();
        s.on_wake_event(wake::WakeEvent::Suspend, now);
        s.on_wake_event(wake::WakeEvent::Resume, now + Duration::from_secs(5));
        s.on_wake_event(wake::WakeEvent::DisplayOff, now + Duration::from_secs(6));
        s.on_wake_event(wake::WakeEvent::DisplayOn, now + Duration::from_secs(10));
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.attempts, 0);

        // Empty Enter starts a passwordless check and unlocks on success.
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        assert_eq!(s.attempts, 1);
        assert_eq!(settle(&mut s), AppControl::Unlock);
        assert_eq!(password_attempts.load(Ordering::Acquire), 0);
    }

    #[test]
    fn on_enter_miss_hands_over_to_password_and_typing_interrupts_hung_scan() {
        let release = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&release);
        let password_attempts = Arc::new(AtomicUsize::new(0));
        let p = Arc::clone(&password_attempts);
        let mut s = screen_with(false, move || {
            Box::new(BiometricThenPassword {
                release_scan: Arc::clone(&r),
                scan_succeeds: false,
                password_attempts: Arc::clone(&p),
            })
        });
        s.look.cfg.biometric_trigger = LockBiometricTrigger::OnEnter;
        press(&mut s, keys::RETURN);
        pump_until(&mut s, |s| s.active_prompt.is_some());
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.note, Some(Note::Error("Face not recognized".into())));
        type_text(&mut s, "open sesame");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
        assert_eq!(password_attempts.load(Ordering::Acquire), 1);

        // Typing interrupts a hung passwordless scan started by empty Enter.
        let hung_release = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let hr = Arc::clone(&hung_release);
        let fin = Arc::clone(&finished);
        let made = Arc::new(AtomicUsize::new(0));
        let mut s = screen_with(false, move || -> Box<dyn Authenticator> {
            if made.fetch_add(1, Ordering::AcqRel) == 0 {
                Box::new(HungBiometricAcceptsLate { release: Arc::clone(&hr), finished: Arc::clone(&fin) })
            } else {
                Box::new(Accept)
            }
        });
        s.look.cfg.biometric_trigger = LockBiometricTrigger::OnEnter;
        press(&mut s, keys::RETURN);
        pump_until(&mut s, |s| s.note == Some(Note::Info("Look at the camera".into())));
        type_text(&mut s, "open sesame");
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.password.as_str(), "open sesame");
        hung_release.store(true, Ordering::Release);
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    #[test]
    fn on_wake_starts_disarmed_arms_on_sleep_or_display_off_and_fires_once_per_wake() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let mut s = screen_with(false, move || Box::new(CountingPam(Arc::clone(&c))));
        s.look.cfg.biometric_trigger = LockBiometricTrigger::OnWake;
        let t0 = Instant::now();

        // Starts disarmed on initial lock: DisplayOn / Resume without prior
        // Suspend or DisplayOff must never call PAM.
        s.on_wake_event(wake::WakeEvent::DisplayOn, t0);
        s.on_wake_event(wake::WakeEvent::Resume, t0 + Duration::from_secs(1));
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.attempts, 0);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(calls.load(Ordering::Acquire), 0);

        // Suspend + DisplayOff + Resume + multiple DisplayOn fires ONCE.
        s.on_wake_event(wake::WakeEvent::Suspend, t0 + Duration::from_secs(10));
        s.on_wake_event(wake::WakeEvent::DisplayOff, t0 + Duration::from_secs(10));
        assert_eq!(s.attempts, 0);
        let wake_at = t0 + Duration::from_secs(30);
        s.on_wake_event(wake::WakeEvent::Resume, wake_at);
        assert_eq!(s.phase, Phase::Checking);
        assert_eq!(s.attempts, 1);
        pump_until(&mut s, |s| s.phase == Phase::Idle);
        assert_eq!(calls.load(Ordering::Acquire), 1);

        // Multiple outputs reporting DisplayOn right after Resume must not fire again.
        s.on_wake_event(wake::WakeEvent::DisplayOn, wake_at + Duration::from_millis(20));
        s.on_wake_event(wake::WakeEvent::DisplayOn, wake_at + Duration::from_millis(60));
        assert_eq!(s.attempts, 1);
        assert_eq!(calls.load(Ordering::Acquire), 1);

        // Display-off -> display-on after cooldown fires once more.
        let off_at = wake_at + wake::WAKE_COOLDOWN + Duration::from_secs(2);
        s.on_wake_event(wake::WakeEvent::DisplayOff, off_at);
        s.on_wake_event(wake::WakeEvent::DisplayOn, off_at + Duration::from_secs(5));
        assert_eq!(s.phase, Phase::Checking);
        assert_eq!(s.attempts, 2);
        pump_until(&mut s, |s| s.phase == Phase::Idle);
        assert_eq!(calls.load(Ordering::Acquire), 2);

        // Manual empty Enter retry still works in OnWake mode.
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        assert_eq!(s.attempts, 3);
        pump_until(&mut s, |s| s.phase == Phase::Idle);
        assert_eq!(calls.load(Ordering::Acquire), 3);
    }

    #[test]
    fn on_wake_never_clobbers_typed_password_or_active_prompt_and_typing_cancels_wake_scan() {
        // 1. Typed text is never clobbered by a wake event.
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let mut s = screen_with(false, move || Box::new(CountingPam(Arc::clone(&c))));
        s.look.cfg.biometric_trigger = LockBiometricTrigger::OnWake;
        let t0 = Instant::now();
        s.on_wake_event(wake::WakeEvent::DisplayOff, t0);
        type_text(&mut s, "sec");
        s.on_wake_event(wake::WakeEvent::DisplayOn, t0 + Duration::from_secs(5));
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.password.as_str(), "sec");
        assert_eq!(s.attempts, 0);

        // 2. An active PAM prompt is never interrupted by a wake event.
        let release = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&release);
        let password_attempts = Arc::new(AtomicUsize::new(0));
        let p = Arc::clone(&password_attempts);
        let mut s = screen_with(false, move || {
            Box::new(BiometricThenPassword {
                release_scan: Arc::clone(&r),
                scan_succeeds: false,
                password_attempts: Arc::clone(&p),
            })
        });
        s.look.cfg.biometric_trigger = LockBiometricTrigger::OnWake;
        press(&mut s, keys::RETURN);
        pump_until(&mut s, |s| s.active_prompt.is_some());
        assert_eq!(s.attempts, 1);
        s.on_wake_event(wake::WakeEvent::DisplayOff, t0 + Duration::from_secs(10));
        s.on_wake_event(wake::WakeEvent::DisplayOn, t0 + Duration::from_secs(20));
        assert!(s.active_prompt.is_some());
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.attempts, 1);

        // 3. Sleep observer channel + wake fd triggers a scan in `update()`
        // and typing immediately cancels it while keeping every keystroke.
        let hung_release = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let hr = Arc::clone(&hung_release);
        let fin = Arc::clone(&finished);
        let made = Arc::new(AtomicUsize::new(0));
        let mut s = screen_with(false, move || -> Box<dyn Authenticator> {
            if made.fetch_add(1, Ordering::AcqRel) == 0 {
                Box::new(HungBiometricAcceptsLate { release: Arc::clone(&hr), finished: Arc::clone(&fin) })
            } else {
                Box::new(Accept)
            }
        });
        s.look.cfg.biometric_trigger = LockBiometricTrigger::OnWake;
        let (tx, rx) = std::sync::mpsc::channel();
        let wake_fd = wake::WakeFd::new().expect("eventfd");
        s.attach_sleep_observer(rx, Some(Arc::clone(&wake_fd)));
        tx.send(SleepEvent::Suspending).unwrap();
        tx.send(SleepEvent::Resumed).unwrap();
        wake_fd.wake();
        assert_eq!(s.update(Instant::now()), AppControl::Continue);
        assert_eq!(s.phase, Phase::Checking);
        pump_until(&mut s, |s| s.note == Some(Note::Info("Look at the camera".into())));

        type_text(&mut s, "open sesame");
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.password.as_str(), "open sesame");
        hung_release.store(true, Ordering::Release);
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    #[test]
    fn the_clock_wakes_the_idle_screen_at_its_next_change_only() {
        let (minute, second, slack) = (Duration::from_millis(MS_PER_MINUTE), Duration::from_millis(MS_PER_SECOND), Duration::from_millis(TICK_SLACK_MS));
        assert_eq!(until_next_tick(0, 0, true), second + slack);
        assert_eq!(until_next_tick(10, 250, true), Duration::from_millis(750) + slack);
        assert_eq!(until_next_tick(0, 0, false), minute + slack);
        assert_eq!(until_next_tick(30, 500, false), Duration::from_millis(29_500) + slack);
        assert_eq!(until_next_tick(59, 999, false), Duration::from_millis(1) + slack);
        // A leap second (second 60, or 1000+ ms) stays within a tick.
        assert!(until_next_tick(60, 1999, false) <= minute + slack);
        assert!(until_next_tick(59, 1500, true) <= second + slack);

        let mut s = screen(false);
        s.animating = false;
        s.look.cfg.widgets.items.clear();
        s.look.custom_time = true;
        let now = Instant::now();
        s.look.time_pattern = "%H:%M".into();
        let idle = s.next_wakeup(now);
        assert!(idle > Duration::ZERO && idle <= minute + slack, "{idle:?}");
        s.look.time_pattern = "%H:%M:%S".into();
        assert!(s.next_wakeup(now) <= second + slack, "a clock with seconds wakes every second");
        // Lock widgets look in for their data once a second.
        s.look.time_pattern = "%H:%M".into();
        s.look.cfg.widgets.items = vec![mandara_config::desktop_widgets::DesktopWidget { enabled: true, ..Default::default() }];
        assert!(s.next_wakeup(now) <= WIDGET_POLL);
    }

    /// In the grace period any input unlocks; once the shell has ended it
    /// (before sleep, an explicit lock), the password is needed.
    #[test]
    fn an_ended_grace_period_needs_the_password() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = screen(false);
        s.grace = Some(grace::tests::started(dir.path()));
        s.pointer_activity();
        assert_eq!(s.phase, Phase::Unlocking);

        let mut s = screen(false);
        s.grace = Some(grace::tests::started(dir.path()));
        std::fs::remove_file(dir.path().join("lock-grace")).unwrap();
        s.pointer_activity();
        assert_eq!(s.phase, Phase::Idle);
        type_text(&mut s, "a");
        assert_eq!((s.phase, s.typed.len()), (Phase::Idle, 1), "the key starts a password");
    }

    /// The input that uses the grace may be the key that suspends: the lock
    /// asked for before the unlock completes wins.
    #[test]
    fn a_request_during_the_unlock_keeps_the_session_locked() {
        let frame = Duration::from_millis(8);
        for asked in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut s = screen(false);
            s.grace = Some(grace::tests::started(dir.path()));
            let mut now = Instant::now();
            s.update(now);
            s.pointer_activity();
            assert_eq!((s.phase, s.update(now + frame)), (Phase::Unlocking, AppControl::Continue));
            if asked {
                std::fs::remove_file(dir.path().join("lock-grace")).unwrap();
            }
            let mut control = AppControl::Continue;
            while control == AppControl::Continue && s.phase == Phase::Unlocking {
                now += frame;
                control = s.update(now);
            }
            assert_eq!(control == AppControl::Unlock, !asked);
            if asked {
                assert!(s.needs_redraw());
                s.pointer_activity();
                assert_eq!(s.phase, Phase::Idle, "the grace is gone for good");
                type_text(&mut s, "a");
                assert_eq!(s.typed.len(), 1);
            }
        }
    }

    #[test]
    fn the_session_locker_shows_black_until_the_lock_is_confirmed() {
        let mut locker = SessionLocker::new(true, false);
        let now = Instant::now();
        assert_eq!(locker.next_wakeup(now), LOAD_POLL);
        assert!(!locker.needs_redraw());
        assert_eq!(locker.update(now), AppControl::Continue);
        locker.key(KeyInput { keysym: keys::RETURN, utf8: String::new(), ctrl: false, alt: false });
        let mut pm = Pixmap::new(16, 8).unwrap();
        pm.fill(tiny_skia::Color::WHITE);
        let info = SurfaceInfo { output: "TEST-1".into(), width: 16, height: 8, scale: 1.0, focused: true };
        locker.draw(&info, &mut pm.as_mut(), now);
        assert!(pm.data().as_chunks::<4>().0.iter().all(|p| *p == [0, 0, 0, 255]));
    }

    /// A child that ends with `code`.
    fn ends_with(code: i32) -> std::io::Result<std::process::Child> {
        std::process::Command::new("sh").args(["-c", &format!("exit {code}")]).spawn()
    }

    #[test]
    fn a_locker_that_keeps_crashing_is_replaced_by_the_bare_one_then_given_up_on() {
        let mut kinds = Vec::new();
        supervise(ends_with(RELOCK_EXIT).unwrap(), |kind| {
            kinds.push(kind);
            ends_with(RELOCK_EXIT)
        });
        let expected = [vec![LockerKind::Full; MAX_RESTARTS], vec![LockerKind::Minimal; MAX_RESTARTS]].concat();
        assert_eq!(kinds, expected);
    }

    #[test]
    fn a_locker_that_recovers_is_not_restarted_again() {
        let mut starts = 0;
        supervise(ends_with(RELOCK_EXIT).unwrap(), |_| {
            starts += 1;
            ends_with(0)
        });
        assert_eq!(starts, 1);
    }

    #[test]
    fn a_locker_that_unlocked_or_was_refused_is_not_restarted() {
        for code in [0, 1] {
            let refused = supervise(ends_with(code).unwrap(), |_| -> std::io::Result<std::process::Child> { unreachable!("restarted after exit code {code}") });
            assert_eq!(refused, code == 1, "exit code {code}");
        }
    }

    #[test]
    fn supervision_ends_when_no_locker_can_be_started() {
        let mut tries = 0;
        supervise(ends_with(RELOCK_EXIT).unwrap(), |_| {
            tries += 1;
            Err(std::io::Error::other("no such program"))
        });
        assert_eq!(tries, 1);
    }

    #[test]
    fn crash_detection() {
        use std::os::unix::process::ExitStatusExt as _;
        assert!(crashed(std::process::ExitStatus::from_raw(9))); // SIGKILL
        assert!(crashed(std::process::ExitStatus::from_raw(101 << 8))); // panic
        assert!(!crashed(std::process::ExitStatus::from_raw(0)));
        assert!(!crashed(std::process::ExitStatus::from_raw(1 << 8))); // refused
        assert!(crashed(std::process::ExitStatus::from_raw(RELOCK_EXIT << 8)));
    }

    #[test]
    fn draws_a_frame_without_panicking() {
        let mut s = screen(false);
        let mut pm = Pixmap::new(320, 240).unwrap();
        let info = SurfaceInfo { output: "TEST-1".into(), width: 320, height: 240, scale: 1.0, focused: true };
        s.keyboard(&KeyboardState { caps_lock: true, layout: "English (US)".into() });
        type_text(&mut s, "ab");
        s.draw(&info, &mut pm.as_mut(), Instant::now());
        // The backdrop is opaque on a real lock.
        assert!(pm.data().as_chunks::<4>().0.iter().all(|p| p[3] == 255));
    }

    #[test]
    fn public_widgets_preserve_blank_outputs_and_password_checks() {
        let mut s = screen(false);
        s.look.cfg.widgets.items.push(Default::default());
        s.look.cfg.blank_other_outputs = true;
        let mut pm = Pixmap::new(320, 240).unwrap();
        let info = SurfaceInfo { output: "TEST-2".into(), width: 320, height: 240, scale: 1.0, focused: false };
        s.draw(&info, &mut pm.as_mut(), Instant::now());
        assert!(pm.data().as_chunks::<4>().0.iter().all(|p| *p == [0, 0, 0, 255]));
        assert!(!s.widgets.pending());
        type_text(&mut s, "wrong fixture password");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Continue);
        assert_eq!(s.phase, Phase::Idle);
    }

    /// A settled frame (pops finished) at `scale`.
    fn frame(s: &mut LockScreen, scale: f32, at: Instant) -> Pixmap {
        let (w, h) = (640u32, 400u32);
        let mut pm = Pixmap::new((w as f32 * scale) as u32, (h as f32 * scale) as u32).unwrap();
        let info = SurfaceInfo { output: "TEST-1".into(), width: w, height: h, scale, focused: true };
        s.draw(&info, &mut pm.as_mut(), at);
        pm
    }

    /// Bounding box `(x0, y0, x1, y1)` of the pixels that differ.
    fn diff_box(a: &Pixmap, b: &Pixmap) -> Option<(u32, u32, u32, u32)> {
        let w = a.width();
        let mut found: Option<(u32, u32, u32, u32)> = None;
        for (i, (pa, pb)) in a.pixels().iter().zip(b.pixels()).enumerate() {
            if pa != pb {
                let (x, y) = (i as u32 % w, i as u32 / w);
                found = Some(found.map_or((x, y, x, y), |(x0, y0, x1, y1)| (x0.min(x), y0.min(y), x1.max(x), y1.max(y))));
            }
        }
        found
    }

    #[test]
    fn typing_and_deleting_never_move_the_other_symbols() {
        for mode in [mandara_config::desktop::PasswordSymbols::Shapes, mandara_config::desktop::PasswordSymbols::ShapesToDots] {
            for rtl in [false, true] {
                for scale in [1.0, 1.5, 1.75] {
                    let mut s = screen(false);
                    s.look.cfg.password_symbols = mode;
                    s.reveal.snap_to(1.0);
                    s.rtl = rtl;
                    still_face(&mut s);
                    type_text(&mut s, "abc");
                    let three = frame(&mut s, scale, settled());
                    type_text(&mut s, "d");
                    let four = frame(&mut s, scale, settled());
                    // Only the new symbol's box changed: no re-centring.
                    let (x0, y0, x1, y1) = diff_box(&three, &four).expect("the fourth symbol is drawn");
                    let row = Row::new(1000.0, PASSWORD_TEXT_PX * scale, 1.0);
                    assert!(x1 - x0 < row.advance as u32, "{} px changed at scale {scale}, rtl {rtl}, mode {mode:?}", x1 - x0 + 1);
                    assert!(y1 - y0 <= row.size as u32 + 1);
                    // Deleting it (once its fade is over) restores the first frame exactly.
                    press(&mut s, keys::BACKSPACE);
                    let back = frame(&mut s, scale, settled());
                    assert_eq!(diff_box(&three, &back), None, "scale {scale}, rtl {rtl}, mode {mode:?}");
                }
            }
        }
    }

    #[test]
    fn shapes_to_dots_morphs_from_shape_into_dot_and_idles_when_done() {
        let mut s = screen(false);
        s.look.cfg.password_symbols = mandara_config::desktop::PasswordSymbols::ShapesToDots;
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        type_text(&mut s, "ab");
        let born = *s.typed.last().unwrap();
        let hold = s.look.password_shape_hold();

        // During hold + morph, the animation loop remains active and mid-hold
        // renders a distinct random shape rather than the settled dot.
        let _ = s.update(born + hold / 2);
        assert!(s.animating, "still holding shape before morph");
        let mid_hold = frame(&mut s, 1.0, born + hold / 2);

        let _ = s.update(born + hold + symbols::MORPH / 2);
        assert!(s.animating, "still morphing into dot");
        let mid_morph = frame(&mut s, 1.0, born + hold + symbols::MORPH / 2);

        let done_at = born + hold + symbols::MORPH + Duration::from_millis(50);
        let _ = s.update(done_at);
        assert!(!s.animating, "animation stops once every shape settles into a dot");
        let settled_dots = frame(&mut s, 1.0, done_at);

        assert!(diff_box(&mid_hold, &settled_dots).is_some());
        assert!(diff_box(&mid_morph, &settled_dots).is_some());
    }

    #[test]
    fn lock_customizations_apply_across_clock_field_avatar_and_vignette() {
        use mandara_config::desktop::{LockAvatarShape, LockClockColor, LockFieldStyle};
        let mut base = screen(false);
        base.reveal.snap_to(1.0);
        still_face(&mut base);
        let default_pm = frame(&mut base, 1.0, settled());

        for mutate in [
            Box::new(|s: &mut LockScreen| s.look.cfg.clock_scale = 1.35) as Box<dyn FnOnce(&mut LockScreen)>,
            Box::new(|s| s.look.cfg.clock_color = LockClockColor::Gradient),
            Box::new(|s| s.look.cfg.clock_color = LockClockColor::Accent),
            Box::new(|s| s.look.cfg.clock_color = LockClockColor::Dim),
            Box::new(|s| s.look.cfg.vignette = 0.65),
            Box::new(|s| s.look.cfg.field_style = LockFieldStyle::Solid),
            Box::new(|s| s.look.cfg.field_style = LockFieldStyle::Outlined),
            Box::new(|s| s.look.cfg.field_style = LockFieldStyle::Underline),
            Box::new(|s| s.look.cfg.field_width = 460.0),
            Box::new(|s| s.look.cfg.avatar_shape = LockAvatarShape::Squircle),
            Box::new(|s| s.look.cfg.avatar_shape = LockAvatarShape::RoundedSquare),
            Box::new(|s| s.look.cfg.avatar_shape = LockAvatarShape::Scalloped),
            Box::new(|s| s.look.cfg.greeting = "Welcome back, {user}".into()),
            Box::new(|s| s.look.cfg.prompt_text = "Passphrase".into()),
        ] {
            let mut s = screen(false);
            s.reveal.snap_to(1.0);
            still_face(&mut s);
            mutate(&mut s);
            let customized = frame(&mut s, 1.0, settled());
            assert!(customized.data().as_chunks::<4>().0.iter().all(|p| p[3] == 255));
            assert!(diff_box(&default_pm, &customized).is_some(), "customization must visibly change rendered frame");
        }
    }

    #[test]
    fn reduced_motion_shows_symbols_at_once() {
        let mut s = screen(false);
        s.reveal.snap_to(1.0);
        s.look.reduced_motion = true;
        still_face(&mut s);
        let now = Instant::now();
        type_text(&mut s, "ab");
        let at_once = frame(&mut s, 1.0, now);
        let settled = frame(&mut s, 1.0, now + Duration::from_secs(1));
        assert_eq!(diff_box(&at_once, &settled), None);
        // A deletion leaves nothing to fade.
        press(&mut s, keys::BACKSPACE);
        assert!(!s.fades.active(now, s.animate_symbols()));
        assert_eq!(s.update(now), AppControl::Continue);
        assert!(!s.animating);
    }

    #[test]
    fn a_new_entry_gets_new_shapes_and_one_entry_keeps_them() {
        let mut s = screen(false);
        type_text(&mut s, "abc");
        let seed = s.symbol_seed;
        press(&mut s, keys::BACKSPACE);
        type_text(&mut s, "x");
        assert_eq!(s.symbol_seed, seed, "same entry, same shapes");
        press(&mut s, keys::ESCAPE);
        type_text(&mut s, "y");
        assert_ne!(s.symbol_seed, seed);
    }

    /// The Material You design draws on every screen size and scale, in
    /// both reading directions, typed into and checking, and differs from
    /// the Mandara design; its avatar turns with keystrokes.
    #[test]
    fn the_material_design_draws_everywhere() {
        let sizes = [(1280u32, 800u32, 1.0f32), (1920, 1080, 1.0), (2560, 1440, 1.5), (1366, 768, 1.25), (1440, 900, 2.0)];
        for rtl in [false, true] {
            for (w, h, scale) in sizes {
                let draw = |s: &mut LockScreen| {
                    let mut pm = Pixmap::new((w as f32 * scale) as u32, (h as f32 * scale) as u32).unwrap();
                    let info = SurfaceInfo { output: "TEST-1".into(), width: w, height: h, scale, focused: true };
                    s.draw(&info, &mut pm.as_mut(), Instant::now() + Duration::from_secs(1));
                    pm
                };
                let mut mandara = screen(false);
                mandara.reveal.snap_to(1.0);
                mandara.rtl = rtl;
                let mut you = screen(false);
                you.reveal.snap_to(1.0);
                you.rtl = rtl;
                you.look.cfg.design = mandara_config::desktop::LockDesign::MaterialYou;
                type_text(&mut you, "abc");
                assert!(you.spin.target() > 0.0, "keystrokes turn the avatar");
                let a = draw(&mut mandara);
                let b = draw(&mut you);
                assert!(b.data().as_chunks::<4>().0.iter().all(|p| p[3] == 255), "{w}x{h}@{scale}: opaque");
                assert!(diff_box(&a, &b).is_some(), "{w}x{h}@{scale}: the design is drawn");
                press(&mut you, keys::RETURN);
                assert_eq!(you.phase, Phase::Checking);
                let _ = draw(&mut you);
            }
        }
        // The Mandara design never turns anything.
        let mut s = screen(false);
        type_text(&mut s, "abc");
        assert_eq!(s.spin.target(), 0.0);
    }

    /// Dynamic colour: the wallpaper's leading colour comes with the
    /// decoded backdrop when the Material design asks for it.
    #[test]
    fn the_wallpaper_brings_its_colour_for_the_material_design() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.png");
        image::RgbaImage::from_pixel(640, 360, image::Rgba([200, 40, 60, 255])).save(&path).unwrap();
        let (_, seed) = load_wallpaper(path.clone(), 2.0, true).recv_timeout(Duration::from_secs(20)).unwrap();
        let (seed, luma) = seed.expect("a leading colour");
        assert!(seed.hue() < 40.0 || seed.hue() > 330.0, "red: hue {}", seed.hue());
        assert!((0.0..0.5).contains(&luma), "a deep red is dark: {luma}");
        let (_, none) = load_wallpaper(path, 2.0, false).recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(none, None);
    }

    #[test]
    fn all_login_designs_keep_the_lock_opaque_and_secondary_outputs_blank() {
        use mandara_config::desktop::LockDesign;
        let mut hashes = std::collections::HashSet::new();
        for design in LockDesign::ALL {
            for rtl in [false, true] {
                let mut s = screen(false);
                s.rtl = rtl;
                s.reveal.snap_to(1.0);
                let mut look = look::LockLook::default();
                look.cfg.design = design;
                look.cfg.show_battery = false;
                look.reduced_motion = true;
                s.set_look(look, None);
                type_text(&mut s, "secret");
                s.keyboard(&KeyboardState { caps_lock: true, layout: "English (US)".into() });
                let mut pm = Pixmap::new(960, 600).unwrap();
                let mut info = SurfaceInfo { output: "TEST-1".into(), width: 960, height: 600, scale: 1.0, focused: true };
                s.draw(&info, &mut pm.as_mut(), Instant::now());
                assert!(pm.pixels().iter().all(|pixel| pixel.alpha() == 255), "{design:?}");
                if !rtl {
                    use std::hash::{Hash, Hasher};
                    let mut hash = std::hash::DefaultHasher::new();
                    pm.data().hash(&mut hash);
                    assert!(hashes.insert(hash.finish()), "distinct composition for {design:?}");
                }
                info.focused = false;
                s.look.cfg.blank_other_outputs = true;
                s.draw(&info, &mut pm.as_mut(), Instant::now());
                assert!(pm.pixels().iter().all(|pixel| [pixel.red(), pixel.green(), pixel.blue(), pixel.alpha()] == [0, 0, 0, 255]));
                press(&mut s, keys::RETURN);
                assert_eq!(settle(&mut s), AppControl::Continue);
                assert!(matches!(s.note, Some(Note::Error(_))));
            }
        }
    }

    #[test]
    fn a_long_track_title_stays_on_the_screen() {
        let (w, h) = (640u32, 400u32);
        let info = SurfaceInfo { output: "TEST-1".into(), width: w, height: h, scale: 1.0, focused: false };
        // What the lock screen shows beside `media`, and the columns it changes.
        let columns = |design, rtl, media: &str| {
            let shown = |media: Option<String>| {
                let mut s = screen(false);
                still_face(&mut s);
                s.reveal.snap_to(1.0);
                s.rtl = rtl;
                s.look.cfg.design = design;
                s.look.cfg.background = mandara_config::desktop::LockBackground::Color;
                s.look.snapshot = look::Snapshot { media, notifications: 3, weather: Some("24°C".into()) };
                let mut pm = Pixmap::new(w, h).unwrap();
                s.draw(&info, &mut pm.as_mut(), Instant::now() + Duration::from_secs(1));
                pm
            };
            let (with, without) = (shown(Some(media.into())), shown(None));
            let changed: Vec<u32> = (0..w).filter(|x| (0..h).any(|y| with.pixel(*x, y) != without.pixel(*x, y))).collect();
            (changed[0], changed[changed.len() - 1])
        };
        let long = "A symphony whose title nobody ever finished reading aloud ".repeat(4);
        for design in mandara_config::desktop::LockDesign::ALL {
            for rtl in [false, true] {
                for media in [long.as_str(), "أغنية طويلة لا ينتهي اسمها أبدًا ".repeat(6).as_str()] {
                    let (first, last) = columns(design, rtl, media);
                    assert!(first >= 8 && last < w - 8, "{design:?} {rtl}: {first}..{last}");
                }
            }
        }
    }

    /// The scalloped avatar's morph shown in the checking snapshot.
    const MORPH_PREVIEW: f32 = material::MORPH_CHECKING;

    /// Renders typing / error / Caps Lock states to PNGs for a visual check:
    /// `MANDARA_LOCK_SNAPSHOTS=/tmp/x cargo test -p mandara-ui lock_snapshots -- --ignored`.
    #[test]
    #[ignore]
    fn lock_snapshots() {
        let Some(dir) = std::env::var_os("MANDARA_LOCK_SNAPSHOTS").map(PathBuf::from) else { return };
        std::fs::create_dir_all(&dir).unwrap();
        let save_at = |s: &mut LockScreen, name: &str, at: Instant| {
            let (w, h) = (1280u32, 800u32);
            let mut pm = Pixmap::new(w * 3 / 2, h * 3 / 2).unwrap();
            let info = SurfaceInfo { output: "TEST-1".into(), width: w, height: h, scale: 1.5, focused: true };
            s.draw(&info, &mut pm.as_mut(), at);
            let rgba: Vec<u8> = pm.pixels().iter().flat_map(|p| { let c = p.demultiply(); [c.red(), c.green(), c.blue(), c.alpha()] }).collect();
            image::RgbaImage::from_raw(pm.width(), pm.height(), rgba).unwrap().save(dir.join(format!("{name}.png"))).unwrap();
        };
        let save = |s: &mut LockScreen, name: &str| save_at(s, name, Instant::now() + Duration::from_secs(1));
        for design in mandara_config::desktop::LockDesign::ALL {
            for rtl in [false, true] {
                let mut s = screen(false);
                let mut look = look::LockLook::default();
                look.cfg.design = design;
                look.cfg.background = mandara_config::desktop::LockBackground::Color;
                look.cfg.show_battery = false;
                s.set_look(look, None);
                s.reveal.snap_to(1.0);
                s.rtl = rtl;
                type_text(&mut s, "secret");
                save(&mut s, &format!("{}{}", design.id(), if rtl { "-rtl" } else { "" }));
            }
        }
        for (rtl, dots, tag) in [(false, false, ""), (true, false, "-rtl"), (false, true, "-dots")] {
            let mut s = screen(false);
            s.reveal.snap_to(1.0);
            s.rtl = rtl;
            if dots {
                s.look.cfg.password_symbols = mandara_config::desktop::PasswordSymbols::Dots;
            }
            for (i, c) in "correcthorsebattery".chars().enumerate() {
                type_text(&mut s, &c.to_string());
                if matches!(i + 1, 1 | 4 | 8 | 16 | 19) {
                    save(&mut s, &format!("chars-{:02}{tag}", i + 1));
                }
                if i + 1 == 5 && tag.is_empty() {
                    // Mid-pop of the fifth symbol.
                    let born = *s.typed.last().unwrap();
                    save_at(&mut s, "chars-05-pop", born + Duration::from_millis(45));
                }
            }
            if tag.is_empty() {
                press(&mut s, keys::BACKSPACE);
                let gone = Instant::now();
                save_at(&mut s, "delete-fade", gone + Duration::from_millis(60));
            }
        }
        let mut s = screen(false);
        s.reveal.snap_to(1.0);
        type_text(&mut s, "secret");
        s.keyboard(&KeyboardState { caps_lock: true, layout: "English (US)".into() });
        save(&mut s, "typing");
        press(&mut s, keys::RETURN);
        settle(&mut s);
        s.flash.snap_to(1.0);
        s.shake.snap_to(-14.0);
        save(&mut s, "error");
        // The Material You design: empty, typing (both directions), a
        // wrong password and checking.
        for (rtl, tag) in [(false, ""), (true, "-rtl")] {
            let mut s = screen(false);
            s.reveal.snap_to(1.0);
            s.rtl = rtl;
            s.look.cfg.design = mandara_config::desktop::LockDesign::MaterialYou;
            s.look.snapshot = look::Snapshot { media: Some("Corniche Radio — Mandara".into()), notifications: 2, weather: Some("24°C".into()) };
            save(&mut s, &format!("you-empty{tag}"));
            type_text(&mut s, "secret");
            s.keyboard(&KeyboardState { caps_lock: false, layout: "English (US)".into() });
            save(&mut s, &format!("you-typing{tag}"));
            if tag.is_empty() {
                press(&mut s, keys::RETURN);
                let at = Instant::now() + Duration::from_millis(300);
                s.morph.snap_to(MORPH_PREVIEW);
                save_at(&mut s, "you-checking", at);
                settle(&mut s);
                s.flash.snap_to(1.0);
                s.morph.snap_to(0.0);
                save(&mut s, "you-error");
            }
        }
        // What is playing, in both directions, by day and by night.
        for lang in [mandara_i18n::Lang::En, mandara_i18n::Lang::Ar] {
            mandara_i18n::with_language(Some(lang), || {
                for dark in [true, false] {
                    for design in mandara_config::desktop::LockDesign::ALL {
                        for (media, tag) in [("Corniche Radio — Mandara", "short"), ("نسم علينا الهوى — فيروز", "arabic"), (LONG_TRACK, "long")] {
                            let mut s = screen(false);
                            s.palette = mandara_theme::engine::default_palette(dark);
                            let mut look = look::LockLook::default();
                            look.cfg.design = design;
                            look.cfg.background = mandara_config::desktop::LockBackground::Color;
                            s.set_look(look, None);
                            s.reveal.snap_to(1.0);
                            s.rtl = lang.is_rtl();
                            s.look.snapshot = look::Snapshot { media: Some(media.into()), notifications: 2, weather: Some("24°C".into()) };
                            save(&mut s, &format!("media-{}-{}-{}-{tag}", design.id(), lang.code(), if dark { "dark" } else { "light" }));
                        }
                    }
                }
            });
        }
    }

    /// A title with its performers, longer than any screen is wide.
    const LONG_TRACK: &str = "Symphony No. 9 in D minor, Op. 125 “Choral”: IV. Presto, Allegro ma non troppo, Allegro assai vivace, alla marcia — Alexandria Philharmonic Orchestra and Choir";

    struct SurfacePool {
        info: SurfaceInfo,
        width: u32,
        height: u32,
        abgr: bool,
        buffers: Vec<(Pixmap, DamageList)>,
        next_slot: usize,
    }

    impl SurfacePool {
        fn new(info: SurfaceInfo, slots: usize, abgr: bool) -> Self {
            let width = ((info.width as f32) * info.scale).round().max(1.0) as u32;
            let height = ((info.height as f32) * info.scale).round().max(1.0) as u32;
            let full = DamageList::full(width, height);
            let buffers = (0..slots)
                .map(|_| (Pixmap::new(width, height).unwrap(), full))
                .collect();
            Self { info, width, height, abgr, buffers, next_slot: 0 }
        }

        fn swap_rb_rect(pm: &mut Pixmap, rect: DamageRect) {
            let w = pm.width();
            let h = pm.height();
            let r = rect.clamp(w, h);
            if r.is_empty() {
                return;
            }
            let stride = w as usize * 4;
            let data = pm.data_mut();
            for y in r.y..(r.y + r.height) {
                let start = y as usize * stride + r.x as usize * 4;
                let end = start + r.width as usize * 4;
                for px in data[start..end].as_chunks_mut::<4>().0 {
                    px.swap(0, 2);
                }
            }
        }

        fn draw_and_verify(&mut self, s: &mut LockScreen, now: Instant) -> DamageList {
            let slot = self.next_slot;
            self.next_slot = (self.next_slot + 1) % self.buffers.len();
            let repair = self.buffers[slot].1;
            let damage = s
                .draw_region(&self.info, &mut self.buffers[slot].0.as_mut(), now, &repair)
                .clamp(self.width, self.height);
            let mut paint_list = damage;
            paint_list.extend(&repair);
            if !self.abgr {
                for &r in paint_list.as_slice() {
                    Self::swap_rb_rect(&mut self.buffers[slot].0, r);
                }
            }
            self.buffers[slot].1 = DamageList::EMPTY;
            for (i, (_, pending)) in self.buffers.iter_mut().enumerate() {
                if i != slot {
                    pending.extend(&damage);
                }
            }

            let mut reference = Pixmap::new(self.width, self.height).unwrap();
            s.draw_uncached(&self.info, &mut reference.as_mut(), now);
            if !self.abgr {
                Self::swap_rb_rect(&mut reference, DamageRect::full(self.width, self.height));
            }
            assert_eq!(
                self.buffers[slot].0.data(),
                reference.data(),
                "pixel mismatch for {:?} rtl={} soft_alpha={} abgr={} slots={} slot={slot}",
                s.look.cfg.design,
                s.rtl,
                s.soft_alpha,
                self.abgr,
                self.buffers.len(),
            );
            damage
        }
    }

    fn run_parity_sequence(
        design: mandara_config::desktop::LockDesign,
        rtl: bool,
        soft_alpha: f32,
        slots: usize,
        abgr: bool,
    ) {
        let mut s = screen(false);
        let mut look = look::LockLook::default();
        look.cfg.design = design;
        look.cfg.show_battery = false;
        s.set_look(look, None);
        s.rtl = rtl;
        s.set_soft_alpha(soft_alpha);
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        let now = settled();
        s.update(now);

        let info = SurfaceInfo {
            output: "DP-1".into(),
            width: 960,
            height: 600,
            scale: 1.0,
            focused: true,
        };
        let mut pool = SurfacePool::new(info, slots, abgr);

        let _ = pool.draw_and_verify(&mut s, now);

        type_text(&mut s, "a");
        s.update(now + Duration::from_millis(8));
        let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(8));

        type_text(&mut s, "bc");
        s.update(now + Duration::from_millis(16));
        let partial = pool.draw_and_verify(&mut s, now + Duration::from_millis(16));
        assert!(
            partial.total_area() < (960u64 * 600) / 2,
            "{design:?}: expected partial damage while typing, got area {}",
            partial.total_area()
        );

        s.keyboard(&KeyboardState { caps_lock: true, layout: "English (US)".into() });
        let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(24));

        s.reject(Note::Error("Wrong password".into()));
        s.update(now + Duration::from_millis(40));
        let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(40));

        s.phase = Phase::Checking;
        s.checking_len = 3;
        s.spinner_elapsed = 0.25;
        s.shake.snap_to(0.0);
        s.flash.snap_to(0.0);
        let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(56));

        s.phase = Phase::Idle;
        s.note = None;
        s.clear_password();
        s.keyboard(&KeyboardState { caps_lock: false, layout: "English (US)".into() });
        s.morph.snap_to(0.0);
        s.spin.snap_to(0.0);
        let settled_at = now + Duration::from_secs(2);
        s.update(settled_at);
        let _ = pool.draw_and_verify(&mut s, settled_at);
    }

    #[test]
    fn partial_damage_matches_uncached_byte_for_byte_across_all_designs() {
        for design in mandara_config::desktop::LockDesign::ALL {
            run_parity_sequence(design, false, 0.0, 2, true);
            run_parity_sequence(design, true, 0.35, 3, false);
        }
    }

    #[test]
    fn patches_are_zero_bytes_at_rest_and_stay_under_budget_at_1080p_and_4k() {
        for (label, width, height, scale, max_bytes) in [
            ("1080p", 1920u32, 1080u32, 1.0f32, 1024 * 1024usize),
            ("4K", 1920u32, 1080u32, 2.0f32, 3 * 1024 * 1024usize),
        ] {
            for design in [
                mandara_config::desktop::LockDesign::Mandara,
                mandara_config::desktop::LockDesign::MaterialYou,
            ] {
                let mut s = screen(false);
                let mut look = look::LockLook::default();
                look.cfg.design = design;
                look.cfg.show_battery = false;
                s.set_look(look, None);
                s.reveal.snap_to(1.0);
                still_face(&mut s);
                let now = settled();
                s.update(now);

                let info = SurfaceInfo { output: "DP-1".into(), width, height, scale, focused: true };
                let (pw, ph) = ((width as f32 * scale) as u32, (height as f32 * scale) as u32);
                let mut pm = Pixmap::new(pw, ph).unwrap();
                let full = DamageList::full(pw, ph);

                let _ = s.draw_region(&info, &mut pm.as_mut(), now, &full);
                let idle_bytes = s
                    .output_scenes
                    .first()
                    .and_then(|e| e.scene.patches.as_ref())
                    .map_or(0, cache::StaticPatches::approx_bytes);
                assert_eq!(idle_bytes, 0, "{label} {design:?}: idle must hold 0 B");

                type_text(&mut s, "a");
                s.update(now + Duration::from_millis(8));
                let _ = s.draw_region(&info, &mut pm.as_mut(), now + Duration::from_millis(8), &full);
                let active_bytes = s
                    .output_scenes
                    .first()
                    .and_then(|e| e.scene.patches.as_ref())
                    .map_or(0, cache::StaticPatches::approx_bytes);
                assert!(active_bytes > 0, "{label} {design:?}: active typing should capture patches");
                assert!(
                    active_bytes < max_bytes,
                    "{label} {design:?}: active patches {active_bytes} B exceeded ceiling {max_bytes} B"
                );

                s.clear_password();
                s.morph.snap_to(0.0);
                s.spin.snap_to(0.0);
                let rest = now + Duration::from_secs(2);
                s.update(rest);
                let _ = s.draw_region(&info, &mut pm.as_mut(), rest, &DamageList::EMPTY);
                let after_clear_bytes = s
                    .output_scenes
                    .first()
                    .and_then(|e| e.scene.patches.as_ref())
                    .map_or(0, cache::StaticPatches::approx_bytes);
                assert_eq!(after_clear_bytes, 0, "{label} {design:?}: clearing password must drop patches to 0 B");
            }
        }
    }

    #[test]
    fn material_you_multiline_error_clears_without_ghost_pixels() {
        for rtl in [false, true] {
            let mut s = screen(false);
            let mut look = look::LockLook::default();
            look.cfg.design = mandara_config::desktop::LockDesign::MaterialYou;
            look.cfg.show_battery = false;
            s.set_look(look, None);
            s.rtl = rtl;
            s.reveal.snap_to(1.0);
            still_face(&mut s);
            let now = settled();
            s.update(now);

            let info = SurfaceInfo { output: "DP-1".into(), width: 960, height: 600, scale: 1.0, focused: true };
            let mut pool = SurfacePool::new(info, 2, false);
            let _ = pool.draw_and_verify(&mut s, now);

            type_text(&mut s, "x");
            s.update(now + Duration::from_millis(8));
            let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(8));

            s.note = Some(Note::Error("Line 1: PAM error\nLine 2: details\nLine 3: retry later".into()));
            let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(16));

            s.note = None;
            let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(24));
            let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(32));
        }
    }

    #[test]
    fn unfocused_output_skips_auth_frames_handles_focus_switch_and_isolates_widgets() {
        let mut s = screen(false);
        s.look.cfg.show_battery = false;
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        let now = settled();
        s.update(now);

        let dp1_focused = SurfaceInfo { output: "DP-1".into(), width: 960, height: 540, scale: 1.0, focused: true };
        let hdmi_unfocused = SurfaceInfo { output: "HDMI-A-1".into(), width: 640, height: 360, scale: 1.0, focused: false };

        let mut pm1 = Pixmap::new(960, 540).unwrap();
        let mut pm2 = Pixmap::new(640, 360).unwrap();
        let _ = s.draw_region(&dp1_focused, &mut pm1.as_mut(), now, &DamageList::full(960, 540));
        let _ = s.draw_region(&hdmi_unfocused, &mut pm2.as_mut(), now, &DamageList::full(640, 360));
        s.drawn();

        type_text(&mut s, "abc");
        s.update(now + Duration::from_millis(8));
        assert!(s.surface_needs_redraw(&dp1_focused));
        assert!(!s.surface_needs_redraw(&hdmi_unfocused));
        let _ = s.draw_region(&dp1_focused, &mut pm1.as_mut(), now + Duration::from_millis(8), &DamageList::full(960, 540));
        assert!(s.output_scenes.iter().find(|e| e.output == "DP-1").unwrap().scene.patches.is_some());
        assert!(s.output_scenes.iter().find(|e| e.output == "HDMI-A-1").unwrap().scene.patches.is_none());

        s.reject(Note::Error("Wrong password".into()));
        s.update(now + Duration::from_millis(16));
        assert!(!s.surface_needs_redraw(&hdmi_unfocused));

        let dp1_unfocused = SurfaceInfo { focused: false, ..dp1_focused.clone() };
        let hdmi_focused = SurfaceInfo { focused: true, ..hdmi_unfocused.clone() };
        assert!(s.surface_needs_redraw(&dp1_unfocused));
        assert!(s.surface_needs_redraw(&hdmi_focused));
        let _ = s.draw_region(&hdmi_focused, &mut pm2.as_mut(), now + Duration::from_millis(24), &DamageList::full(640, 360));
        assert!(s.output_scenes.iter().find(|e| e.output == "DP-1").unwrap().scene.patches.is_none());
        assert!(s.output_scenes.iter().find(|e| e.output == "HDMI-A-1").unwrap().scene.patches.is_some());

        let _ = s.draw_region(&dp1_unfocused, &mut pm1.as_mut(), now + Duration::from_millis(24), &DamageList::full(960, 540));
        s.drawn();
        assert!(!s.surface_needs_redraw(&dp1_unfocused));

        s.look.time_pattern = "12:01".into();
        s.ensure_clock_text();
        assert!(s.surface_needs_redraw(&dp1_unfocused));

        let mut cfg_widgets = mandara_config::preauth::Widgets::default();
        cfg_widgets.items.push(mandara_config::desktop_widgets::DesktopWidget::default());
        s.widgets.update(&cfg_widgets, (1920, 1080), &s.look.widget_fonts, &s.palette, true, false);
        assert_eq!(s.widgets.revision_for((640, 360)), 0);
        s.widgets.clear();
    }

    #[test]
    fn overflow_outside_auth_patch_falls_back_cleanly_with_byte_exact_parity() {
        let mut s = screen(false);
        s.look.cfg.show_battery = false;
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        let now = settled();
        s.update(now);

        let info = SurfaceInfo { output: "DP-1".into(), width: 960, height: 600, scale: 1.0, focused: true };
        let mut pool = SurfacePool::new(info, 2, false);
        let _ = pool.draw_and_verify(&mut s, now);

        type_text(&mut s, "a");
        s.update(now + Duration::from_millis(8));
        let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(8));

        s.shake.snap_to(-260.0);
        s.note = Some(Note::Error(
            "An unusually wide status line that extends well beyond the resting password pill envelope".into(),
        ));
        let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(16));

        s.shake.snap_to(0.0);
        s.note = None;
        let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(24));
    }

    #[test]
    fn reduced_motion_freezes_checking_spinner_and_skips_shake_impulse() {
        let release = Arc::new(AtomicBool::new(false));
        let mut s = screen_that_hangs_once(false, &release);
        s.look.reduced_motion = true;
        s.reveal.snap_to(1.0);
        still_face(&mut s);

        let t0 = Instant::now();
        s.reject(Note::Error("Wrong password".into()));
        assert_eq!(s.shake.value(), 0.0);
        s.update(t0);
        s.update(t0 + Duration::from_millis(16));
        assert_eq!(s.shake.value(), 0.0);

        type_text(&mut s, "guess");
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        s.flash.snap_to(0.0);
        s.morph.snap_to_target();
        s.spin.snap_to_target();
        s.update(t0 + Duration::from_millis(32));
        s.update(t0 + Duration::from_millis(100));
        assert_eq!(s.spinner_elapsed, 0.0);
        assert!(!s.animating);
        assert!(s.next_wakeup(t0 + Duration::from_millis(100)) <= LOAD_POLL);

        release.store(true, Ordering::Release);
        s.abandon_attempt(None);

        let mut fast = screen(false);
        fast.reveal.snap_to(1.0);
        fast.phase = Phase::Checking;
        let _scope = mandara_core::spring::MotionScope::new(2.0);
        let t1 = Instant::now();
        fast.update(t1);
        let before = fast.spinner_elapsed;
        fast.update(t1 + Duration::from_millis(16));
        let delta_2x = fast.spinner_elapsed - before;
        let expected = 0.016 * mandara_core::spring::time_scale() * 2.0;
        assert!(
            (delta_2x - expected).abs() < 0.004,
            "expected ~{expected:.4}s delta at 2x speed, got {delta_2x}"
        );
    }

    #[test]
    fn unfocused_monitor_spawns_deferred_widget_update_after_inflight_render_finishes() {
        let mut s = screen(false);
        s.look.cfg.show_battery = false;
        s.look.cfg.widgets.items.push(mandara_config::desktop_widgets::DesktopWidget::default());
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        let now = settled();
        s.update(now);

        let hdmi_unfocused = SurfaceInfo {
            output: "HDMI-A-1".into(),
            width: 640,
            height: 360,
            scale: 1.0,
            focused: false,
        };
        let mut pm = Pixmap::new(640, 360).unwrap();

        let old_tx = s.widgets.hold_inflight_render(
            &s.look.cfg.widgets,
            (640, 360),
            &s.look.widget_fonts,
            &s.palette,
            s.clock_24h,
        );
        let _ = s.draw_region(&hdmi_unfocused, &mut pm.as_mut(), now, &DamageList::full(640, 360));
        s.drawn();
        assert!(!s.surface_needs_redraw(&hdmi_unfocused));

        s.clock_24h = !s.clock_24h;
        s.widgets_input_rev = s.widgets_input_rev.wrapping_add(1);
        assert!(s.surface_needs_redraw(&hdmi_unfocused));
        let _ = s.draw_region(
            &hdmi_unfocused,
            &mut pm.as_mut(),
            now + Duration::from_millis(8),
            &DamageList::full(640, 360),
        );
        s.drawn();
        assert!(!s.surface_needs_redraw(&hdmi_unfocused));

        old_tx.send(Pixmap::new(1, 1)).unwrap();
        s.update(now + Duration::from_millis(16));
        assert_eq!(s.widgets.revision_for((640, 360)), 0);
        assert!(s.widgets.needs_spawn_for((640, 360)));
        assert!(s.surface_needs_redraw(&hdmi_unfocused));

        let _ = s.draw_region(
            &hdmi_unfocused,
            &mut pm.as_mut(),
            now + Duration::from_millis(24),
            &DamageList::full(640, 360),
        );
        s.drawn();
        assert!(!s.widgets.needs_spawn_for((640, 360)));

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut tick = now + Duration::from_millis(32);
        while s.widgets.revision_for((640, 360)) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
            tick += Duration::from_millis(8);
            s.update(tick);
        }
        assert!(s.widgets.revision_for((640, 360)) >= 1);
        assert!(s.surface_needs_redraw(&hdmi_unfocused));

        let _ = s.draw_region(&hdmi_unfocused, &mut pm.as_mut(), tick, &DamageList::full(640, 360));
        s.drawn();
        assert!(!s.widgets.pending());
        assert!(!s.surface_needs_redraw(&hdmi_unfocused));
        assert!(s.next_wakeup(Instant::now()) > ANIMATION_TICK);
    }

    #[test]
    fn clearing_all_lock_widgets_clears_canvas_and_drops_active_state() {
        let mut s = screen(false);
        s.look.cfg.show_battery = false;
        s.look.cfg.widgets.items.push(mandara_config::desktop_widgets::DesktopWidget::default());
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        let now = settled();
        s.update(now);

        let info = SurfaceInfo {
            output: "HDMI-A-1".into(),
            width: 640,
            height: 360,
            scale: 1.0,
            focused: false,
        };
        let mut pm = Pixmap::new(640, 360).unwrap();
        let _old_tx = s.widgets.hold_inflight_render(
            &s.look.cfg.widgets,
            (640, 360),
            &s.look.widget_fonts,
            &s.palette,
            s.clock_24h,
        );
        let _ = s.draw_region(&info, &mut pm.as_mut(), now, &DamageList::full(640, 360));
        s.drawn();
        assert_eq!(s.widgets.revision_for((640, 360)), 0);
        assert!(s.widgets.is_active());

        let mut cleared_look = s.look.clone();
        cleared_look.cfg.widgets.items.clear();
        s.set_look(cleared_look, None);
        assert!(s.surface_needs_redraw(&info));

        let _ = s.draw_region(&info, &mut pm.as_mut(), now + Duration::from_millis(8), &DamageList::full(640, 360));
        s.drawn();
        assert!(!s.widgets.is_active());
        assert!(!s.widgets.pending());
        assert!(!s.surface_needs_redraw(&info));
    }

    #[test]
    fn blanked_unfocused_output_redraws_on_scale_or_size_change_without_accumulating_entries() {
        let mut s = screen(false);
        s.look.cfg.show_battery = false;
        s.look.cfg.blank_other_outputs = true;
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        let now = settled();
        s.update(now);

        let mut info = SurfaceInfo {
            output: "HDMI-A-1".into(),
            width: 640,
            height: 360,
            scale: 1.0,
            focused: false,
        };
        let mut pm1 = Pixmap::new(640, 360).unwrap();
        let _ = s.draw_region(&info, &mut pm1.as_mut(), now, &DamageList::full(640, 360));
        s.drawn();
        assert!(!s.surface_needs_redraw(&info));
        assert_eq!(s.output_scenes.len(), 1);

        info.scale = 1.5;
        assert!(s.surface_needs_redraw(&info));
        let mut pm2 = Pixmap::new(960, 540).unwrap();
        let _ = s.draw_region(&info, &mut pm2.as_mut(), now + Duration::from_millis(8), &DamageList::full(960, 540));
        s.drawn();
        assert!(!s.surface_needs_redraw(&info));
        assert_eq!(s.output_scenes.len(), 1);

        info.width = 800;
        info.height = 450;
        assert!(s.surface_needs_redraw(&info));
        let mut pm3 = Pixmap::new(1200, 675).unwrap();
        let _ = s.draw_region(&info, &mut pm3.as_mut(), now + Duration::from_millis(16), &DamageList::full(1200, 675));
        s.drawn();
        assert!(!s.surface_needs_redraw(&info));
        assert_eq!(s.output_scenes.len(), 1);
    }

    fn biometric_screen(
        design: mandara_config::desktop::LockDesign,
        biometric_animation: bool,
        make: impl Fn() -> Box<dyn Authenticator> + Send + Sync + 'static,
    ) -> LockScreen {
        let mut s = screen_with(false, make);
        let mut look = look::LockLook::default();
        look.cfg.design = design;
        look.cfg.show_battery = false;
        look.cfg.biometric_animation = biometric_animation;
        look.cfg.biometric_trigger = LockBiometricTrigger::OnEnter;
        s.set_look(look, None);
        s.reveal.snap_to(1.0);
        still_face(&mut s);
        s
    }

    #[test]
    fn biometric_partial_damage_parity_disjoint_regions_and_all_modalities() {
        let info = SurfaceInfo { output: "DP-1".into(), width: 1280, height: 800, scale: 1.0, focused: true };
        let modalities = [
            ScanModality::Face,
            ScanModality::Fingerprint,
            ScanModality::SecurityKey,
            ScanModality::Generic,
        ];

        for (idx, design) in mandara_config::desktop::LockDesign::ALL.into_iter().enumerate() {
            let modality = modalities[idx % modalities.len()];
            for (rtl, slots, abgr) in [(false, 2, true), (true, 3, false)] {
                let mut s = biometric_screen(design, true, || Box::new(Accept));
                s.rtl = rtl;
                let now = settled();
                s.update(now);

                let mut pool = SurfacePool::new(info.clone(), slots, abgr);
                let _ = pool.draw_and_verify(&mut s, now);

                s.phase = Phase::Checking;
                s.attempt_kind = Some(AttemptKind::Passwordless);
                s.scan.begin_scan(modality, false);
                s.update(now + Duration::from_millis(8));
                s.morph.snap_to_target();
                s.spin.snap_to_target();
                let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(8));

                s.update(now + Duration::from_millis(24));
                let scan_dmg = pool.draw_and_verify(&mut s, now + Duration::from_millis(24));
                let scene = &s.output_scenes.first().unwrap().scene;
                assert!(!scene.prev_pill_rect.is_empty(), "{design:?} {modality:?}: pill rect missing");
                assert!(
                    !scene.prev_auth_rect.intersects(scene.prev_pill_rect),
                    "{design:?}: auth {:?} and pill {:?} should be disjoint",
                    scene.prev_auth_rect,
                    scene.prev_pill_rect
                );
                assert_eq!(
                    scan_dmg.as_slice().len(),
                    2,
                    "{design:?} {modality:?}: expected 2 disjoint damage rects, got {scan_dmg:?}"
                );
                assert_eq!(
                    scan_dmg.total_area(),
                    scene.prev_auth_rect.area() + scene.prev_pill_rect.area(),
                    "{design:?} {modality:?}: damage merged instead of staying disjoint"
                );

                s.scan.succeed(now + Duration::from_millis(32), false);
                s.update(now + Duration::from_millis(48));
                let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(48));

                s.phase = Phase::Idle;
                s.attempt_kind = None;
                s.scan.miss(now + Duration::from_millis(64), false);
                s.update(now + Duration::from_millis(80));
                let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(80));

                s.scan.cancel(false);
                s.update(now + Duration::from_millis(96));
                let _ = pool.draw_and_verify(&mut s, now + Duration::from_millis(96));

                let mut t = now + Duration::from_millis(96);
                for _ in 0..160 {
                    t += Duration::from_millis(16);
                    s.update(t);
                    if !s.scan.is_pill_visible() && !s.animating {
                        break;
                    }
                }
                assert!(!s.scan.is_pill_visible(), "{design:?}: pill did not retract");
                let _ = pool.draw_and_verify(&mut s, t);
                let _ = pool.draw_and_verify(&mut s, t + Duration::from_millis(16));
            }
        }
    }

    #[test]
    fn biometric_pill_patch_is_absent_when_typing_and_zero_bytes_at_rest() {
        for (label, width, height, scale, max_pill_bytes) in [
            ("1080p", 1920u32, 1080u32, 1.0f32, 256 * 1024usize),
            ("4K", 1920u32, 1080u32, 2.0f32, 512 * 1024usize),
        ] {
            let info = SurfaceInfo { output: "DP-1".into(), width, height, scale, focused: true };
            let (pw, ph) = ((width as f32 * scale) as u32, (height as f32 * scale) as u32);
            let full = DamageList::full(pw, ph);
            let mut pm = Pixmap::new(pw, ph).unwrap();

            let mut off = biometric_screen(mandara_config::desktop::LockDesign::Mandara, false, || Box::new(Accept));
            let now = settled();
            off.update(now);
            type_text(&mut off, "abc");
            off.update(now + Duration::from_millis(8));
            let _ = off.draw_region(&info, &mut pm.as_mut(), now + Duration::from_millis(8), &full);
            let off_patches = off.output_scenes.first().unwrap().scene.patches.as_ref().unwrap();
            assert!(off_patches.pill_bg.is_none(), "{label}: typing with biometric_animation=false must not allocate pill_bg");

            let mut on = biometric_screen(mandara_config::desktop::LockDesign::MaterialYou, true, || Box::new(Accept));
            on.update(now);
            on.phase = Phase::Checking;
            on.attempt_kind = Some(AttemptKind::Passwordless);
            on.scan.begin_scan(ScanModality::Face, false);
            on.update(now + Duration::from_millis(8));
            let _ = on.draw_region(&info, &mut pm.as_mut(), now + Duration::from_millis(8), &full);
            let pill_bytes = on
                .output_scenes
                .first()
                .unwrap()
                .scene
                .patches
                .as_ref()
                .and_then(|p| p.pill_bg.as_ref())
                .map_or(0, cache::Patch::approx_bytes);
            assert!(pill_bytes > 0 && pill_bytes < max_pill_bytes, "{label}: pill_bg {pill_bytes} B out of bounds");

            on.phase = Phase::Idle;
            on.attempt_kind = None;
            on.scan.cancel(true);
            on.morph.snap_to(0.0);
            on.spin.snap_to(0.0);
            let rest = now + Duration::from_secs(1);
            on.update(rest);
            let _ = on.draw_region(&info, &mut pm.as_mut(), rest, &DamageList::EMPTY);
            assert!(
                on.output_scenes.first().unwrap().scene.patches.is_none(),
                "{label}: idle after scan cancel must release all patches to 0 B"
            );
        }
    }

    struct ChallengePam {
        info_msg: &'static str,
        prompt_secret: bool,
        prompt_msg: &'static str,
        expected: &'static str,
    }

    impl Authenticator for ChallengePam {
        fn authenticate(&mut self, _: &str, conv: &mut dyn Conversation) -> AuthResult {
            let _ = conv.answer(Prompt::Info(self.info_msg));
            let prompt = if self.prompt_secret {
                Prompt::Secret(self.prompt_msg)
            } else {
                Prompt::Visible(self.prompt_msg)
            };
            match conv.answer(prompt) {
                Ok(Some(ans)) if ans.as_str() == self.expected => AuthResult { ok: true, error: None, messages: Vec::new() },
                _ => AuthResult { ok: false, error: Some("denied".into()), messages: Vec::new() },
            }
        }
    }

    #[test]
    fn multistep_challenge_prompts_never_trigger_biometric_miss() {
        for (secret, msg, expected) in [
            (false, "Password:", true),
            (true, "PIN:", true),
            (true, "Enter FIDO2 PIN:", true),
            (true, "Smart card PIN:", true),
            (true, "Smartcard secret:", true),
            (true, "YubiKey PIN:", true),
            (true, "Verification code:", true),
            (true, "2FA OTP:", true),
            (true, "Passcode:", true),
            (true, "Security token:", true),
            (true, "Challenge:", true),
            (true, "Password:", false),
            (true, "Unix password:", false),
            (true, "Typing password:", false),
            (true, "Opcode password:", false),
        ] {
            assert_eq!(
                is_multistep_challenge_prompt(&PamPrompt { secret, message: msg.into() }),
                expected,
                "secret={secret} msg={msg:?}"
            );
        }

        for biometric_animation in [false, true] {
            for (prompt_secret, prompt_msg, answer) in [
                (true, "Enter FIDO2 PIN:", "123456"),
                (false, "Verification code:", "654321"),
                (true, "Smart card PIN:", "0000"),
            ] {
                let mut s = biometric_screen(
                    mandara_config::desktop::LockDesign::Mandara,
                    biometric_animation,
                    move || {
                        Box::new(ChallengePam {
                            info_msg: "Touch your YubiKey",
                            prompt_secret,
                            prompt_msg,
                            expected: answer,
                        })
                    },
                );
                s.start_passwordless();
                pump_until(&mut s, |s| s.active_prompt.is_some());

                assert_eq!(s.phase, Phase::Idle);
                assert_ne!(s.scan.state(), scan::ScanState::Missed);
                assert_eq!(s.flash.value(), 0.0);
                assert!(!s.shake.is_animating());
                assert_eq!(s.shake.value(), 0.0);

                type_text(&mut s, answer);
                press(&mut s, keys::RETURN);
                assert_eq!(settle(&mut s), AppControl::Unlock);
            }
        }
    }

    struct SilentFail;
    impl Authenticator for SilentFail {
        fn authenticate(&mut self, _: &str, _conv: &mut dyn Conversation) -> AuthResult {
            AuthResult { ok: false, error: None, messages: Vec::new() }
        }
    }

    #[test]
    fn biometric_animation_off_skips_pam_inspect_and_preserves_standard_shake_and_handover() {
        let called = Arc::new(AtomicBool::new(false));
        let mark_called = || {
            called.store(true, Ordering::SeqCst);
            Some(pam_inspect::BiometricKind::Face)
        };
        assert_eq!(resolve_modality_with(&None, false, false, mark_called), (ScanModality::Generic, false));
        assert!(!called.load(Ordering::SeqCst));
        assert_eq!(resolve_modality_with(&None, true, true, mark_called), (ScanModality::Generic, false));
        assert!(!called.load(Ordering::SeqCst));

        assert_eq!(
            resolve_modality_with(&None, false, true, || Some(pam_inspect::BiometricKind::Fingerprint)),
            (ScanModality::Fingerprint, false)
        );
        assert_eq!(
            resolve_modality_with(&None, false, true, || Some(pam_inspect::BiometricKind::SmartCard)),
            (ScanModality::Generic, false)
        );
        let demo_auto = Some(DemoRun {
            deadline: Instant::now() + DEMO_TIMEOUT,
            timeout: DEMO_TIMEOUT,
            scan: Some(DemoScanMode::Scan),
            biometric: Some(DemoBiometric::Auto),
        });
        assert_eq!(resolve_modality_with(&demo_auto, false, true, || None), (ScanModality::Face, false));
        assert_eq!(
            resolve_modality_with(&demo_auto, false, true, || Some(pam_inspect::BiometricKind::SmartCard)),
            (ScanModality::Generic, false)
        );
        let demo_key = Some(DemoRun {
            deadline: Instant::now() + DEMO_TIMEOUT,
            timeout: DEMO_TIMEOUT,
            scan: None,
            biometric: Some(DemoBiometric::Key),
        });
        assert_eq!(resolve_modality_with(&demo_key, false, true, mark_called), (ScanModality::SecurityKey, true));
        assert!(!called.load(Ordering::SeqCst));

        let mut off_fail = biometric_screen(mandara_config::desktop::LockDesign::Mandara, false, || Box::new(SilentFail));
        off_fail.start_passwordless();
        pump_until(&mut off_fail, |s| s.phase == Phase::Idle);
        assert_eq!(off_fail.note, Some(Note::Error(t("Couldn't verify. Enter your password.").into())));
        assert!(!off_fail.scan.is_pill_visible());
        let t0 = Instant::now();
        off_fail.update(t0);
        off_fail.update(t0 + Duration::from_millis(16));
        let off_shake = off_fail.shake.value().abs();

        let mut on_fail = biometric_screen(mandara_config::desktop::LockDesign::Mandara, true, || Box::new(SilentFail));
        on_fail.start_passwordless();
        pump_until(&mut on_fail, |s| s.phase == Phase::Idle);
        assert_eq!(on_fail.scan.state(), scan::ScanState::Missed);
        on_fail.update(t0);
        on_fail.update(t0 + Duration::from_millis(16));
        let on_shake = on_fail.shake.value().abs();
        assert!(off_shake > on_shake * 1.5, "off mode should keep standard reject shake ({off_shake}) > biometric miss shake ({on_shake})");

        let release = Arc::new(AtomicBool::new(true));
        let attempts = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&release);
        let a = Arc::clone(&attempts);
        let mut off_prompt = biometric_screen(mandara_config::desktop::LockDesign::Mandara, false, move || {
            Box::new(BiometricThenPassword {
                release_scan: Arc::clone(&r),
                scan_succeeds: false,
                password_attempts: Arc::clone(&a),
            })
        });
        off_prompt.start_passwordless();
        pump_until(&mut off_prompt, |s| s.active_prompt.is_some());
        assert!(!off_prompt.shake.is_animating());
        assert_eq!(off_prompt.flash.value(), 0.0);
        assert_eq!(off_prompt.scan.state(), scan::ScanState::Idle);

        let r2 = Arc::clone(&release);
        let a2 = Arc::clone(&attempts);
        let mut on_prompt = biometric_screen(mandara_config::desktop::LockDesign::Mandara, true, move || {
            Box::new(BiometricThenPassword {
                release_scan: Arc::clone(&r2),
                scan_succeeds: false,
                password_attempts: Arc::clone(&a2),
            })
        });
        on_prompt.start_passwordless();
        pump_until(&mut on_prompt, |s| s.active_prompt.is_some());
        assert_eq!(on_prompt.scan.state(), scan::ScanState::Missed);
        assert!(on_prompt.shake.is_animating());
        assert!(on_prompt.flash.value() > 0.9);
    }

    #[test]
    fn floating_pill_clearance_across_all_designs_viewports_and_clock_scales() {
        use mandara_config::desktop::LockDesign;

        let mut s = screen(false);
        s.reveal.snap_to(1.0);
        s.phase = Phase::Checking;
        s.attempt_kind = Some(AttemptKind::Passwordless);
        s.scan.begin_scan(ScanModality::Face, true);
        let clock_ref = ("12:00", None, Some("Friday, 20 March"));

        for (w, h) in [
            (640u32, 480u32),
            (800, 600),
            (800, 1280),
            (1480, 1000),
            (1920, 1080),
            (2560, 1440),
            (3440, 1440),
            (3840, 2160),
        ] {
            let info = SurfaceInfo { output: "TEST-1".into(), width: w, height: h, scale: 1.0, focused: true };
            let mut pm = Pixmap::new(w, h).unwrap();

            for design in LockDesign::ALL {
                for show_avatar in [true, false] {
                    if design == LockDesign::Meridian && show_avatar {
                        continue;
                    }
                    for clock_scale in [0.6f32, 0.7, 1.0, 1.3, 1.5] {
                        let mut look = look::LockLook::default();
                        look.cfg.design = design;
                        look.cfg.show_avatar = show_avatar;
                        look.cfg.show_date = true;
                        look.cfg.clock_scale = clock_scale;
                        look.cfg.background = mandara_config::desktop::LockBackground::Color;
                        look.cfg.show_battery = false;
                        look.cfg.biometric_animation = true;
                        look.snapshot = look::Snapshot {
                            weather: Some("24°C".into()),
                            media: Some("Corniche Radio".into()),
                            notifications: 3,
                        };
                        s.set_look(look, None);
                        s.look.time_pattern = "12:00".into();
                        s.look.custom_time = true;

                        let layout = if design == LockDesign::MaterialYou {
                            cache::SceneLayout::Material(
                                s.draw_material_static(&info, &mut pm.as_mut(), (0.0, 1.0, 1.0), clock_ref, None)
                                    .expect("material layout"),
                            )
                        } else if design.tokens().is_some() {
                            cache::SceneLayout::Lower(
                                s.draw_design_static(&info, &mut pm.as_mut(), (0.0, 1.0), clock_ref, None)
                                    .expect("design layout"),
                            )
                        } else {
                            cache::SceneLayout::Lower(
                                s.draw_mandara_static(&info, &mut pm.as_mut(), (0.0, 1.0), clock_ref, None)
                                    .expect("mandara layout"),
                            )
                        };

                        let pill_layout = match layout {
                            cache::SceneLayout::Material(ml) => ml.pill,
                            cache::SceneLayout::Lower(lower) => lower.pill,
                            cache::SceneLayout::Unfocused => panic!("expected focused layout"),
                        };
                        let pill_rect = s.scan.pill_bounds(pill_layout, (w, h));
                        assert!(!pill_rect.is_empty());
                        assert!(pill_rect.x + pill_rect.width <= w);
                        assert!(pill_rect.y + pill_rect.height <= h);

                        match layout {
                            cache::SceneLayout::Material(ml) => {
                                let pill_bottom = ml.pill.cy + scan::PILL_HEIGHT_PX * ml.pill.unit * 0.5;
                                let shadow_bottom = pill_bottom
                                    + scan::PILL_SHADOW_SPREAD_PX * scan::PILL_SHADOW_BOTTOM_FACTOR * ml.pill.unit;
                                let date_top = 64.0 * ml.unit;
                                assert!(
                                    shadow_bottom <= date_top + 0.01,
                                    "MaterialYou {w}x{h} scale={clock_scale}: pill shadow bottom {shadow_bottom} overlaps date top {date_top}"
                                );
                            }
                            cache::SceneLayout::Lower(lower) => {
                                let half_h = scan::PILL_HEIGHT_PX * lower.pill.unit * 0.5;
                                let pill_top = lower.pill.cy - half_h;
                                let pill_bottom = lower.pill.cy + half_h;
                                match design {
                                    LockDesign::Meridian => {
                                        let wide = lower.fw >= lower.fh * design::SPLIT_ASPECT;
                                        let bottom_obstacle = if wide { lower.py } else { lower.card_top };
                                        assert!(pill_top >= lower.top_obstacle_y - 0.5);
                                        assert!(pill_bottom <= bottom_obstacle + 0.5);
                                    }
                                    LockDesign::Mandara => {
                                        assert!(pill_bottom <= L::DATE_TOP * lower.unit);
                                    }
                                    LockDesign::MidnightCard | LockDesign::Ghostline => {
                                        assert!(pill_bottom <= L::CLOCK_TOP * lower.unit);
                                    }
                                    LockDesign::ChromeHalo => {
                                        assert!(pill_top >= 0.0 && pill_bottom <= lower.fh);
                                        if let Some((outer_ring_top, inner_ring_top, clock_y)) = lower.halo_geom {
                                            let card_edge = lower.card_top - design::PANEL_PAD * lower.unit;
                                            let above_outer = pill_bottom <= outer_ring_top + 0.5;
                                            let between_ring_and_card = pill_top >= lower.top_obstacle_y - 0.5
                                                && pill_bottom <= card_edge + 0.5;
                                            let halo_r = clock_y;
                                            let ring_cy = inner_ring_top + halo_r;
                                            let chord_at = |y: f32| {
                                                let dy = y - ring_cy;
                                                2.0 * (halo_r * halo_r - dy * dy).max(0.0).sqrt()
                                            };
                                            let pill_max_w = scan::PILL_MISS_WIDTH_PX * lower.pill.unit;
                                            let inside_upper_dome = pill_top >= inner_ring_top + 0.5
                                                && pill_bottom <= clock_y - 0.5
                                                && chord_at(pill_top) >= pill_max_w
                                                && chord_at(pill_bottom) >= pill_max_w;
                                            assert!(
                                                above_outer || between_ring_and_card || inside_upper_dome,
                                                "ChromeHalo {w}x{h} avatar={show_avatar} clock_scale={clock_scale}: pill ({pill_top}..{pill_bottom}) missed all 3 clear zones (outer={outer_ring_top}, inner={inner_ring_top}, clock_y={clock_y}, obstacle={}, card_edge={card_edge})",
                                                lower.top_obstacle_y
                                            );
                                        }
                                    }
                                    LockDesign::MaterialYou => unreachable!(),
                                }
                            }
                            cache::SceneLayout::Unfocused => panic!("expected focused layout"),
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn reduced_motion_biometric_match_has_zero_hold_and_miss_wakes_at_deadline() {
        let release = Arc::new(AtomicBool::new(true));
        let attempts = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&release);
        let a = Arc::clone(&attempts);
        let mut s = biometric_screen(mandara_config::desktop::LockDesign::Mandara, true, move || {
            Box::new(BiometricThenPassword {
                release_scan: Arc::clone(&r),
                scan_succeeds: true,
                password_attempts: Arc::clone(&a),
            })
        });
        s.look.reduced_motion = true;
        s.start_passwordless();
        pump_until(&mut s, |s| s.phase == Phase::Unlocking);
        assert_eq!(s.scan.state(), scan::ScanState::Matched);
        assert_eq!(s.scan.check_progress(), 1.0);
        assert_eq!(s.scan.hold_deadline(), None);
        assert_eq!(s.exit.target(), 1.0);

        let mut miss_s = biometric_screen(mandara_config::desktop::LockDesign::Mandara, true, || Box::new(SilentFail));
        miss_s.look.reduced_motion = true;
        miss_s.start_passwordless();
        pump_until(&mut miss_s, |s| s.phase == Phase::Idle);
        assert_eq!(miss_s.scan.state(), scan::ScanState::Missed);
        miss_s.flash.snap_to(0.0);
        let now = Instant::now();
        miss_s.update(now);
        assert!(!miss_s.animating);
        let deadline = miss_s.scan.next_deadline().expect("miss hold deadline");
        assert!(miss_s.next_wakeup(now) <= deadline.saturating_duration_since(now) + Duration::from_millis(1));
        miss_s.update(deadline + Duration::from_millis(1));
        assert_eq!(miss_s.scan.state(), scan::ScanState::Idle);
        assert!(!miss_s.scan.is_pill_visible());
    }

    #[test]
    fn typing_cancels_active_biometric_scan_without_losing_keys_or_late_unlock() {
        let release = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&release);
        let f = Arc::clone(&finished);
        let made = Arc::new(AtomicUsize::new(0));
        let mut s = biometric_screen(mandara_config::desktop::LockDesign::Mandara, true, move || -> Box<dyn Authenticator> {
            if made.fetch_add(1, Ordering::AcqRel) == 0 {
                Box::new(HungBiometricAcceptsLate { release: Arc::clone(&r), finished: Arc::clone(&f) })
            } else {
                Box::new(Accept)
            }
        });
        s.start_passwordless();
        pump_until(&mut s, |s| s.note == Some(Note::Info("Look at the camera".into())));
        assert_eq!(s.scan.state(), scan::ScanState::Scanning);
        assert_eq!(s.scan.modality(), ScanModality::Face);

        type_text(&mut s, "o");
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.scan.state(), scan::ScanState::Idle);
        assert_eq!(s.password.as_str(), "o");

        release.store(true, Ordering::Release);
        let start = Instant::now();
        while !finished.load(Ordering::Acquire) {
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(s.update(Instant::now()), AppControl::Continue);
        assert_eq!(s.phase, Phase::Idle);

        type_text(&mut s, "pen sesame");
        assert_eq!(s.password.as_str(), "open sesame");
        press(&mut s, keys::RETURN);
        assert_eq!(settle(&mut s), AppControl::Unlock);
    }

    #[test]
    fn demo_options_validation_and_demo_scan_empty_enter_replay() {
        assert!(validate_options(&LockOptions::default()).is_ok());
        assert!(validate_options(&LockOptions { demo: false, design: Some(mandara_config::desktop::LockDesign::Meridian), ..Default::default() }).is_err());
        assert!(validate_options(&LockOptions { demo: false, demo_scan: Some(DemoScanMode::Scan), ..Default::default() }).is_err());
        assert!(validate_options(&LockOptions { demo: false, demo_biometric: Some(DemoBiometric::Face), ..Default::default() }).is_err());
        assert!(validate_options(&LockOptions {
            demo: true,
            design: Some(mandara_config::desktop::LockDesign::Meridian),
            demo_scan: Some(DemoScanMode::Miss),
            demo_biometric: Some(DemoBiometric::Fingerprint),
            ..Default::default()
        }).is_ok());

        let mut cfg = mandara_config::ShellConfig::default();
        cfg.lock.biometric_animation = false;
        cfg.lock.biometric_trigger = LockBiometricTrigger::Off;
        let run = DemoRun {
            deadline: Instant::now() + DEMO_TIMEOUT,
            timeout: DEMO_TIMEOUT,
            scan: Some(DemoScanMode::Scan),
            biometric: None,
        };
        let mut s = build_screen_with_config(Some(run), true, &cfg);
        assert!(s.demo_biometric_preview());
        assert!(s.biometric_animation_enabled());

        s.locked();
        assert_eq!(s.phase, Phase::Checking);
        assert_eq!(s.attempt_kind, Some(AttemptKind::Passwordless));
        assert_eq!(s.scan.state(), scan::ScanState::Scanning);

        s.abandon_attempt(None);
        assert_eq!(s.phase, Phase::Idle);
        press(&mut s, keys::RETURN);
        assert_eq!(s.phase, Phase::Checking);
        assert_eq!(s.attempt_kind, Some(AttemptKind::Passwordless));
        assert_eq!(s.scan.state(), scan::ScanState::Scanning);
    }
}
