use std::time::{Duration, Instant};

use mandara_core::session_lock::DamageRect;
use mandara_core::{SpringConfig, SpringValue};
use mandara_theme::{Color, MandaraPalette};
use tiny_skia::{
    GradientStop, LineCap, LineJoin, LinearGradient, Paint, Path, PathBuilder, PixmapMut, Point,
    SpreadMode, Stroke, Transform,
};

use super::paint;
use super::pam_inspect::BiometricKind;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ScanModality {
    Face,
    Fingerprint,
    SecurityKey,
    #[default]
    Generic,
}

impl ScanModality {
    pub const fn from_biometric_kind(kind: Option<BiometricKind>) -> Self {
        match kind {
            Some(BiometricKind::Face) => Self::Face,
            Some(BiometricKind::Fingerprint) => Self::Fingerprint,
            Some(BiometricKind::SecurityKey) => Self::SecurityKey,
            Some(BiometricKind::SmartCard) | None => Self::Generic,
        }
    }
}

pub fn infer_modality_from_message(msg: &str) -> Option<ScanModality> {
    const KEY_SUBSTRS: &[&str] = &["yubikey", "fido2", "passkey"];
    const KEY_PHRASES: &[&str] = &[
        "security key", "fido", "u2f", "hardware key", "hardware token",
        "touch the device", "touch the key", "touch your key",
    ];
    const FP_SUBSTRS: &[&str] = &["fingerprint", "fprint"];
    const FP_PHRASES: &[&str] = &["finger", "thumb", "touch the sensor", "touch sensor"];
    const FACE_PHRASES: &[&str] = &["face", "facial", "howdy", "gaze", "camera", "webcam", "infrared"];

    if KEY_SUBSTRS.iter().any(|s| contains_ascii_substr(msg, s))
        || KEY_PHRASES.iter().any(|p| contains_ascii_phrase(msg, p))
    {
        return Some(ScanModality::SecurityKey);
    }
    if FP_SUBSTRS.iter().any(|s| contains_ascii_substr(msg, s))
        || FP_PHRASES.iter().any(|p| contains_ascii_phrase(msg, p))
        || (contains_ascii_phrase(msg, "swipe") && contains_ascii_phrase(msg, "reader"))
    {
        return Some(ScanModality::Fingerprint);
    }
    if FACE_PHRASES.iter().any(|p| contains_ascii_phrase(msg, p)) {
        return Some(ScanModality::Face);
    }
    None
}

pub(super) fn contains_ascii_substr(haystack: &str, needle: &str) -> bool {
    let (hb, nb) = (haystack.as_bytes(), needle.as_bytes());
    !nb.is_empty() && nb.len() <= hb.len() && hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

pub(super) fn contains_ascii_phrase(haystack: &str, needle: &str) -> bool {
    let (hb, nb) = (haystack.as_bytes(), needle.as_bytes());
    if nb.is_empty() || hb.is_empty() {
        return false;
    }
    'outer: for start in 0..hb.len() {
        if !hb[start].eq_ignore_ascii_case(&nb[0]) || (start > 0 && hb[start - 1].is_ascii_alphanumeric()) {
            continue;
        }
        let mut hi = start;
        for &b in nb {
            if b == b' ' {
                let ws = hi;
                while hi < hb.len() && hb[hi].is_ascii_whitespace() { hi += 1; }
                if hi == ws { continue 'outer; }
            } else if hi < hb.len() && hb[hi].eq_ignore_ascii_case(&b) {
                hi += 1;
            } else {
                continue 'outer;
            }
        }
        if hi == hb.len() || !hb[hi].is_ascii_alphanumeric() {
            return true;
        }
    }
    false
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum ScanState {
    #[default]
    Idle,
    Scanning,
    Matched,
    Missed,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ScanStep {
    pub animating: bool,
    pub hold_just_finished: bool,
    pub dirty: bool,
}

#[derive(Copy, Clone)]
pub(super) struct PaintCtx<'a> {
    pub palette: &'a MandaraPalette,
    pub alpha: f32,
    pub scale: f32,
    pub reduced_motion: bool,
}

impl PaintCtx<'_> {
    fn is_valid(&self) -> bool {
        self.scale.is_finite() && self.scale > 0.0 && self.alpha.is_finite() && self.alpha > 0.0
    }
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub(super) struct PillLayout {
    pub cx: f32,
    pub cy: f32,
    pub unit: f32,
}

impl PillLayout {
    fn is_valid(&self) -> bool {
        self.cx.is_finite() && self.cy.is_finite() && self.unit.is_finite() && self.unit > 0.0
    }
}

pub(super) const PILL_HEIGHT_PX: f32 = 40.0;
pub(super) const PILL_TOP_MARGIN_PX: f32 = 18.0;
pub(super) const PILL_COMPACT_TOP_PX: f32 = 8.0;
pub(super) const PILL_BELOW_OBSTACLE_GAP_PX: f32 = 16.0;
pub(super) const PILL_SHADOW_SPREAD_PX: f32 = 12.0;
pub(super) const MISS_SHAKE_HOLD: Duration = Duration::from_millis(260);
pub(super) const BIOMETRIC_MISS_SHAKE: f32 = -1350.0;
pub(super) const ACTIVE_EPSILON: f32 = 0.01;
pub(super) const PILL_VISIBLE_EPSILON: f32 = 0.001;
pub(super) const MISS_BADGE_ALPHA: f32 = 0.24;
pub(super) const MISS_INK_MIX: f32 = 0.65;

const PILL_SEARCH_WIDTH_PX: f32 = 86.0;
const PILL_MATCH_WIDTH_PX: f32 = 46.0;
pub(super) const PILL_MISS_WIDTH_PX: f32 = 92.0;
const PILL_CLOSED_SIZE_PX: f32 = 34.0;
const PILL_MAX_SHAKE_PX: f32 = 9.0;
const PILL_DROP_TRAVEL_PX: f32 = 10.0;
const PILL_MAX_POP_SCALE: f32 = 1.08;
const PILL_MATCH_POP_AMPLITUDE: f32 = 0.06;
const PILL_MATCH_POP_EXPONENT: f32 = 2.11;
const PILL_MAX_GAZE_DRIFT_PX: f32 = 3.0;
const PILL_GAZE_DRIFT_PX: f32 = 2.2;
pub(super) const PILL_SHADOW_BOTTOM_FACTOR: f32 = 1.25;
const PILL_RIM_PAD_PX: f32 = 3.0;
const PILL_AA_MARGIN_PX: f32 = 4.0;

const FACE_SMILE_BEAT: Duration = Duration::from_millis(85);
const FACE_MATCH_HOLD: Duration = Duration::from_millis(220);
const MATCH_HOLD: Duration = Duration::from_millis(185);
const WCAG_AA_CONTRAST: f32 = 4.5;
const BADGE_IGNITE_OPEN_END: f32 = 0.72;
const MISS_TONAL_MIX: f32 = 0.42;
const BEZIER_CIRCLE_K: f32 = 0.552_284_8;
const MIN_STROKE_PX: f32 = 1.1;

const OPEN_SPRING: SpringConfig = SpringConfig::new(440.0, 36.0, 1.0);
const SMILE_SPRING: SpringConfig = SpringConfig::new(1100.0, 46.0, 1.0);
const CHECK_SPRING: SpringConfig = SpringConfig::new(950.0, 61.644_14, 1.0);
const OUTCOME_SPRING: SpringConfig = SpringConfig::new(900.0, 60.0, 1.0);
const MISS_RETRACT_SPRING: SpringConfig = SpringConfig::new(500.0, 44.721_36, 1.0);

const BACKDROP_SAMPLE_X: [f32; 5] = [-0.75, -0.375, 0.0, 0.375, 0.75];
const BACKDROP_SAMPLE_Y: [f32; 3] = [-0.5, 0.0, 0.5];
const BACKDROP_LIGHT_START: f32 = 0.42;
const BACKDROP_LIGHT_END: f32 = 0.58;

const CONVERGE_JOIN_THRESHOLD: f32 = 0.96;
const CONVERGE_STAGGER: [f32; 3] = [0.00, 0.04, 0.02];
const CHECK_A: (f32, f32) = (-0.42, 0.02);
const CHECK_B: (f32, f32) = (-0.10, 0.34);
const CHECK_M: (f32, f32) = (0.16, 0.02);
const CHECK_C: (f32, f32) = (0.44, -0.32);

const FACE_GAZE_PERIOD_SECS: f32 = 2.4;
const FACE_BLINK_START_SECS: f32 = 2.04;
const FACE_BLINK_DURATION_SECS: f32 = 0.115;
const FACE_MATCH_RECENTER_SMILE: f32 = 0.25;
const QUIET_DOT_DISSOLVE_RATE: f32 = 1.8;

const FINGERPRINT_RIDGES: [[(f32, f32); 4]; 3] = [
    [(-0.46, 0.28), (-0.50, -0.58), (0.48, -0.58), (0.44, 0.14)],
    [(-0.29, 0.34), (-0.32, -0.32), (0.32, -0.32), (0.29, 0.30)],
    [(-0.12, 0.36), (-0.14, -0.06), (0.14, -0.06), (0.12, 0.24)],
];
const SECURITY_KEY_CAP: [(f32, f32); 4] = [(-0.30, -0.26), (-0.52, -0.26), (-0.52, 0.26), (-0.30, 0.26)];
const SECURITY_KEY_INNER_ARC: [(f32, f32); 4] = [(-0.06, -0.21), (0.10, -0.09), (0.10, 0.09), (-0.06, 0.21)];
const SECURITY_KEY_OUTER_ARC: [(f32, f32); 4] = [(0.18, -0.33), (0.44, -0.15), (0.44, 0.15), (0.18, 0.33)];

fn unit_clamp(v: f32) -> f32 {
    if v.is_finite() { v.clamp(0.0, 1.0) } else { 0.0 }
}

fn srgb_luma(c: Color) -> f32 {
    let s = c.to_srgba();
    (0.2126 * s.red + 0.7152 * s.green + 0.0722 * s.blue).clamp(0.0, 1.0)
}

fn scale_duration(base: Duration, scale: f32) -> Duration {
    let clamped = if scale.is_finite() {
        scale.clamp(mandara_core::spring::MIN_TIME_SCALE, mandara_core::spring::MAX_TIME_SCALE)
    } else {
        1.0
    };
    base.div_f32(clamped)
}

fn match_hold_for_modality(modality: ScanModality, scale: f32) -> Duration {
    scale_duration(if modality == ScanModality::Face { FACE_MATCH_HOLD } else { MATCH_HOLD }, scale)
}

pub(super) fn mix_match_color(base: Color, palette: &MandaraPalette, tint: f32) -> Color {
    base.mix(palette.success_emerald, unit_clamp(tint))
}

pub(super) fn match_ink(bg: Color, idle_ink: Color, palette: &MandaraPalette, tint: f32) -> Color {
    let target = contrast_ink(palette.success_emerald, idle_ink, palette);
    contrast_ink(bg, idle_ink.mix(target, unit_clamp(tint)), palette)
}

pub(super) fn tint_over(base: Color, overlay: Color, amount: f32) -> Color {
    let a = unit_clamp(amount);
    if a <= 0.0 { return base; }
    if a >= 1.0 { return overlay.with_alpha(base.alpha()); }
    let (b, o) = (base.to_srgba(), overlay.to_srgba());
    let ch = |bv: f32, ov: f32| ((bv + (ov - bv) * a).clamp(0.0, 1.0) * 255.0).round() as u8;
    Color::from_rgba8(ch(b.red, o.red), ch(b.green, o.green), ch(b.blue, o.blue), (b.alpha.clamp(0.0, 1.0) * 255.0).round() as u8)
}

pub(super) fn mix_miss_color(base: Color, palette: &MandaraPalette, pulse: f32) -> Color {
    tint_over(base, palette.urgent_coral, unit_clamp(pulse) * MISS_TONAL_MIX)
}

pub(super) fn contrast_ink(bg: Color, preferred: Color, palette: &MandaraPalette) -> Color {
    if preferred.contrast_ratio(bg) >= WCAG_AA_CONTRAST {
        return preferred;
    }
    let candidates = [palette.on_primary, palette.on_surface, palette.surface_dim, Color::oklch(1.0, 0.0, 0.0), Color::oklch(0.0, 0.0, 0.0)];
    candidates
        .into_iter()
        .find(|c| c.contrast_ratio(bg) >= WCAG_AA_CONTRAST)
        .unwrap_or_else(|| {
            std::iter::once(preferred)
                .chain(candidates)
                .max_by(|a, b| a.contrast_ratio(bg).total_cmp(&b.contrast_ratio(bg)))
                .unwrap_or(preferred)
        })
}

pub(super) fn badge_ignite(open: f32) -> f32 {
    smoothstep(0.0, BADGE_IGNITE_OPEN_END, unit_clamp(open))
}

pub(super) fn draw_progressive_check(pm: &mut PixmapMut<'_>, center: (f32, f32), radius: f32, progress: f32, color: Color, ctx: &PaintCtx<'_>) {
    const LEG1_SHARE: f32 = 0.36;
    if !radius.is_finite() || radius <= 0.0 || !center.0.is_finite() || !center.1.is_finite()
        || !progress.is_finite() || progress <= 0.0 || !ctx.is_valid()
    {
        return;
    }
    let (cx, cy) = center;
    let (p0, p1, p2) = ((cx - radius, cy), (cx - radius * 0.25, cy + radius * 0.70), (cx + radius, cy - radius * 0.65));
    let mut pb = PathBuilder::new();
    pb.move_to(p0.0, p0.1);
    if progress <= LEG1_SHARE {
        let end = lerp_pt(p0, p1, (progress / LEG1_SHARE).clamp(0.0, 1.0));
        pb.line_to(end.0, end.1);
    } else {
        pb.line_to(p1.0, p1.1);
        let end = lerp_pt(p1, p2, ((progress - LEG1_SHARE) / (1.0 - LEG1_SHARE)).clamp(0.0, 1.0));
        pb.line_to(end.0, end.1);
    }
    stroke_round(pm, pb.finish(), color, ctx.alpha, (2.4 * ctx.scale).max(1.4));
}

pub(super) struct ScanIndicator {
    state: ScanState,
    modality: ScanModality,
    from_miss: bool,
    scan_elapsed: f32,
    miss_elapsed: f32,
    miss_hold_until: Option<Instant>,
    check_after: Option<Instant>,
    match_hold_until: Option<Instant>,
    open: SpringValue<f32>,
    smile: SpringValue<f32>,
    check: SpringValue<f32>,
    match_tint: SpringValue<f32>,
    miss_pulse: SpringValue<f32>,
}

impl ScanIndicator {
    pub(super) fn new() -> Self {
        Self {
            state: ScanState::Idle,
            modality: ScanModality::Generic,
            from_miss: false,
            scan_elapsed: 0.0,
            miss_elapsed: 0.0,
            miss_hold_until: None,
            check_after: None,
            match_hold_until: None,
            open: SpringValue::new(0.0, OPEN_SPRING),
            smile: SpringValue::new(0.0, SMILE_SPRING),
            check: SpringValue::new(0.0, CHECK_SPRING),
            match_tint: SpringValue::new(0.0, OUTCOME_SPRING),
            miss_pulse: SpringValue::new(0.0, MISS_RETRACT_SPRING),
        }
    }

    pub(super) fn state(&self) -> ScanState { self.state }
    #[cfg(test)]
    pub(super) fn modality(&self) -> ScanModality { self.modality }
    pub(super) fn set_modality(&mut self, modality: ScanModality) { self.modality = modality; }
    pub(super) fn open(&self) -> f32 { self.open.value().clamp(0.0, 1.0) }
    pub(super) fn match_tint(&self) -> f32 { self.match_tint.value().clamp(0.0, 1.0) }
    pub(super) fn miss_pulse(&self) -> f32 { self.miss_pulse.value().clamp(0.0, 1.0) }
    pub(super) fn check_progress(&self) -> f32 { self.check.value().clamp(0.0, 1.0) }
    pub(super) fn hold_deadline(&self) -> Option<Instant> { self.match_hold_until }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        match (self.match_hold_until, self.miss_hold_until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub(super) fn is_active(&self) -> bool {
        self.state != ScanState::Idle || self.open() > ACTIVE_EPSILON || self.match_tint() > ACTIVE_EPSILON || self.miss_pulse() > ACTIVE_EPSILON
    }

    pub(super) fn is_pill_visible(&self) -> bool {
        self.state != ScanState::Idle || self.open() > PILL_VISIBLE_EPSILON || self.match_tint() > PILL_VISIBLE_EPSILON || self.miss_pulse() > PILL_VISIBLE_EPSILON
    }

    fn all_springs_mut(&mut self) -> [&mut SpringValue<f32>; 5] {
        [&mut self.open, &mut self.smile, &mut self.check, &mut self.match_tint, &mut self.miss_pulse]
    }

    fn clear_deadlines(&mut self) {
        self.miss_hold_until = None;
        self.check_after = None;
        self.match_hold_until = None;
    }

    fn reset_clocks_and_secondary(&mut self) {
        self.from_miss = false;
        self.scan_elapsed = 0.0;
        self.miss_elapsed = 0.0;
        self.clear_deadlines();
        for spring in [&mut self.smile, &mut self.check, &mut self.match_tint, &mut self.miss_pulse] {
            spring.snap_to(0.0);
        }
    }

    pub(super) fn begin_scan(&mut self, modality: ScanModality, reduced_motion: bool) {
        self.state = ScanState::Scanning;
        self.modality = modality;
        self.reset_clocks_and_secondary();
        self.open.set_target(1.0);
        if reduced_motion { self.open.snap_to(1.0); }
    }

    pub(super) fn succeed(&mut self, now: Instant, reduced_motion: bool) {
        self.state = ScanState::Matched;
        self.from_miss = false;
        self.miss_elapsed = 0.0;
        self.miss_hold_until = None;
        self.miss_pulse.snap_to(0.0);
        self.open.set_target(1.0);
        self.match_tint.set_target(1.0);
        if reduced_motion {
            self.open.snap_to(1.0);
            self.smile.snap_to(if self.modality == ScanModality::Face { 1.0 } else { 0.0 });
            self.check.snap_to(1.0);
            self.match_tint.snap_to(1.0);
            self.check_after = None;
            self.match_hold_until = None;
            return;
        }
        let scale = mandara_core::spring::time_scale();
        if self.modality == ScanModality::Face {
            self.smile.set_target(1.0);
            self.check.snap_to(0.0);
            self.check_after = Some(now + scale_duration(FACE_SMILE_BEAT, scale));
        } else {
            self.smile.snap_to(0.0);
            self.check.set_target(1.0);
            self.check_after = None;
        }
        self.match_hold_until = Some(now + match_hold_for_modality(self.modality, scale));
    }

    pub(super) fn miss(&mut self, now: Instant, reduced_motion: bool) {
        self.state = ScanState::Missed;
        self.reset_clocks_and_secondary();
        self.from_miss = true;
        self.miss_hold_until = Some(now + scale_duration(MISS_SHAKE_HOLD, mandara_core::spring::time_scale()));
        self.miss_pulse.snap_to(1.0);
        if reduced_motion { self.open.snap_to(1.0); } else { self.open.set_target(1.0); }
    }

    pub(super) fn cancel(&mut self, reduced_motion: bool) {
        self.state = ScanState::Idle;
        if reduced_motion {
            self.reset_clocks_and_secondary();
            self.open.snap_to(0.0);
            return;
        }
        self.clear_deadlines();
        self.open.set_exit_target(0.0);
        for spring in [&mut self.smile, &mut self.check, &mut self.match_tint, &mut self.miss_pulse] {
            spring.set_target(0.0);
        }
    }

    #[cfg(test)]
    pub(super) fn reset(&mut self) { self.cancel(true); }

    pub(super) fn step(&mut self, dt: f32, now: Instant, reduced_motion: bool) -> ScanStep {
        let (mut moving, mut dirty) = (false, false);
        if !reduced_motion && dt.is_finite() && dt > 0.0 {
            let scaled_dt = dt * mandara_core::spring::time_scale();
            match self.state {
                ScanState::Scanning => self.scan_elapsed += scaled_dt,
                ScanState::Missed => self.miss_elapsed += scaled_dt,
                ScanState::Idle | ScanState::Matched => {}
            }
        }
        if let Some(at) = self.check_after && (reduced_motion || now >= at) {
            self.check_after = None;
            self.check.set_target(1.0);
            moving = true;
            dirty = true;
        }
        if let Some(until) = self.miss_hold_until && now >= until {
            self.miss_hold_until = None;
            dirty = true;
            if reduced_motion {
                self.open.snap_to(0.0);
                self.miss_pulse.snap_to(0.0);
            } else {
                self.open.set_exit_target(0.0);
                self.miss_pulse.set_target(0.0);
                moving = true;
            }
        }
        if reduced_motion {
            dirty |= self.any_spring_animating();
            for spring in self.all_springs_mut() { spring.snap_to_target(); }
            moving = false;
        } else {
            for spring in self.all_springs_mut() { moving |= spring.step(dt); }
        }
        let mut hold_just_finished = false;
        if let Some(until) = self.match_hold_until && (reduced_motion || now >= until) {
            self.match_hold_until = None;
            hold_just_finished = true;
            dirty = true;
        }
        if self.state == ScanState::Missed && self.miss_hold_until.is_none() && !self.open.is_animating() && !self.miss_pulse.is_animating() {
            self.state = ScanState::Idle;
            self.from_miss = false;
            self.miss_elapsed = 0.0;
            dirty = true;
        }
        if self.state == ScanState::Idle && !self.is_pill_visible() {
            self.from_miss = false;
            self.scan_elapsed = 0.0;
            self.miss_elapsed = 0.0;
        }
        let animating = !reduced_motion
            && (moving
                || self.state == ScanState::Scanning
                || self.match_hold_until.is_some()
                || self.miss_hold_until.is_some()
                || self.check_after.is_some()
                || self.any_spring_animating());
        ScanStep { animating, hold_just_finished, dirty }
    }

    fn any_spring_animating(&self) -> bool {
        self.open.is_animating() || self.smile.is_animating() || self.check.is_animating()
            || self.match_tint.is_animating() || self.miss_pulse.is_animating()
    }

    fn smile(&self) -> f32 { self.smile.value().clamp(0.0, 1.0) }

    fn uses_scan_pose(&self, reduced_motion: bool) -> bool {
        !reduced_motion && (matches!(self.state, ScanState::Scanning | ScanState::Matched) || (self.state == ScanState::Idle && !self.from_miss))
    }

    pub(super) fn pill_bounds(&self, layout: PillLayout, surface: (u32, u32)) -> DamageRect {
        if !self.is_pill_visible() || !layout.is_valid() || surface.0 == 0 || surface.1 == 0 {
            return DamageRect::EMPTY;
        }
        let unit = layout.unit;
        let max_half_w = PILL_MISS_WIDTH_PX * 0.5 * PILL_MAX_POP_SCALE * unit;
        let max_half_h = PILL_HEIGHT_PX * 0.5 * PILL_MAX_POP_SCALE * unit;
        let max_dx = (PILL_MAX_SHAKE_PX + PILL_MAX_GAZE_DRIFT_PX) * unit;
        let shadow = PILL_SHADOW_SPREAD_PX * unit;
        let pad = PILL_RIM_PAD_PX * unit + PILL_AA_MARGIN_PX;
        DamageRect::from_f32_bounds(
            layout.cx - max_half_w - max_dx - shadow - pad,
            layout.cy - max_half_h - PILL_DROP_TRAVEL_PX * unit - shadow - pad,
            layout.cx + max_half_w + max_dx + shadow + pad,
            layout.cy + max_half_h + shadow * PILL_SHADOW_BOTTOM_FACTOR + pad,
            surface.0,
            surface.1,
        )
    }

    pub(super) fn draw_floating_pill(&self, pm: &mut PixmapMut<'_>, layout: PillLayout, ctx: &PaintCtx<'_>) {
        let Some(geom) = self.pill_frame_geometry(layout, ctx) else { return };
        let (bg_sample, bg_luma) = sample_backdrop_behind_pill(pm, layout, ctx.palette);
        let light_bg = smoothstep(BACKDROP_LIGHT_START, BACKDROP_LIGHT_END, bg_luma);
        let material = compute_pill_material(bg_sample, light_bg, ctx.palette, geom.match_tint, geom.miss_pulse, self.state == ScanState::Matched);
        self.draw_pill_capsule_and_rims(pm, &geom, &material, light_bg, layout.unit, ctx);
        self.draw_pill_glyph(pm, &geom, &material, layout.unit, ctx);
    }

    fn pill_frame_geometry(&self, layout: PillLayout, ctx: &PaintCtx<'_>) -> Option<PillFrameGeometry> {
        if !self.is_pill_visible() || !layout.is_valid() || !ctx.is_valid() {
            return None;
        }
        let open = self.open();
        let pill_alpha = ctx.alpha.clamp(0.0, 1.0) * open;
        if open <= PILL_VISIBLE_EPSILON || pill_alpha <= PILL_VISIBLE_EPSILON {
            return None;
        }
        let (unit, match_tint, miss_pulse, check_raw, elapsed) =
            (layout.unit, self.match_tint(), self.miss_pulse(), self.check_progress(), self.scan_elapsed);
        let face_gaze_vec = if self.modality == ScanModality::Face && self.uses_scan_pose(ctx.reduced_motion) {
            let (gx, gy) = face_search_gaze(elapsed);
            let keep = if self.state == ScanState::Scanning { 1.0 } else { 1.0 - smoothstep(0.0, FACE_MATCH_RECENTER_SMILE, self.smile()) };
            (gx * keep, gy * keep)
        } else {
            (0.0, 0.0)
        };
        let gaze_drift_x = if self.modality == ScanModality::Face && !ctx.reduced_motion {
            (face_gaze_vec.0 * PILL_GAZE_DRIFT_PX * unit).clamp(-PILL_MAX_GAZE_DRIFT_PX * unit, PILL_MAX_GAZE_DRIFT_PX * unit)
        } else {
            0.0
        };
        let shake_x = self.miss_shake_px(unit, ctx.reduced_motion);
        let drop_dy = if ctx.reduced_motion { 0.0 } else { -PILL_DROP_TRAVEL_PX * unit * (1.0 - open) };
        let pop = match_pop_scale(check_raw, ctx.reduced_motion);
        let width_match = lerp(PILL_SEARCH_WIDTH_PX, PILL_MATCH_WIDTH_PX, ease_out_cubic(check_raw));
        let active_w = if ctx.reduced_motion { width_match } else { lerp(width_match, PILL_MISS_WIDTH_PX, miss_pulse) };
        let pill_w = if ctx.reduced_motion { active_w * unit } else { lerp(PILL_CLOSED_SIZE_PX, active_w, open) * unit * pop };
        let pill_h = if ctx.reduced_motion { PILL_HEIGHT_PX * unit } else { lerp(PILL_CLOSED_SIZE_PX, PILL_HEIGHT_PX, open) * unit * pop };
        let (draw_cx, draw_cy) = (layout.cx + gaze_drift_x + shake_x, layout.cy + drop_dy);
        Some(PillFrameGeometry {
            draw_cx, draw_cy,
            pill_x: draw_cx - pill_w * 0.5, pill_y: draw_cy - pill_h * 0.5,
            pill_w, pill_h, pill_r: pill_h * 0.5,
            face_gaze_vec, shake_x, match_tint, miss_pulse, check_raw, elapsed, pill_alpha,
        })
    }

    fn draw_pill_capsule_and_rims(&self, pm: &mut PixmapMut<'_>, g: &PillFrameGeometry, m: &PillMaterial, light_bg: f32, unit: f32, ctx: &PaintCtx<'_>) {
        let shadow_alpha = lerp(0.28, 0.16, light_bg) * g.pill_alpha;
        paint::soft_shadow(pm, g.pill_x, g.pill_y, g.pill_w, g.pill_h, g.pill_r, PILL_SHADOW_SPREAD_PX * unit, shadow_alpha);
        let capsule = paint::rounded_rect(g.pill_x, g.pill_y, g.pill_w, g.pill_h, g.pill_r);
        paint::fill(pm, &capsule, &paint::solid(m.fill, m.fill_alpha * g.pill_alpha));

        let sheen_alpha = lerp(lerp(0.11, 0.36, light_bg), 0.28, g.match_tint) * g.pill_alpha;
        if sheen_alpha > PILL_VISIBLE_EPSILON {
            let white = Color::oklch(1.0, 0.0, 0.0);
            let sheen = paint::linear((g.pill_x, g.pill_y), (g.pill_x, g.pill_y + g.pill_h * 0.48), paint::skia(white, sheen_alpha), paint::skia(white, 0.0));
            paint::fill(pm, &capsule, &sheen);
        }

        let dark_rim_w = (1.15 * unit).max(MIN_STROKE_PX);
        let light_rim_w = unit.max(MIN_STROKE_PX);
        let base_rim = (1.0 - g.match_tint).clamp(0.0, 1.0) * (1.0 - g.miss_pulse).clamp(0.0, 1.0);
        if base_rim > ACTIVE_EPSILON {
            let dark_w = (1.0 - light_bg) * base_rim * g.pill_alpha;
            if dark_w > ACTIVE_EPSILON {
                paint::glass_rim(pm, &capsule, g.pill_x, g.pill_y, g.pill_w, g.pill_h, ctx.palette.specular_rim_light, ctx.palette.specular_rim_shadow, 0.64 * dark_w, dark_rim_w);
            }
            let light_w = light_bg * base_rim * g.pill_alpha;
            if light_w > ACTIVE_EPSILON {
                let hairline_ink = contrast_ink(m.effective_bg, ctx.palette.on_surface, ctx.palette);
                paint::stroke(pm, &capsule, &paint::solid(hairline_ink, 0.14 * light_w), light_rim_w);
            }
        }
        if g.match_tint > ACTIVE_EPSILON {
            let emerald_light = ctx.palette.success_emerald.mix(Color::oklch(1.0, 0.0, 0.0), 0.38);
            paint::glass_rim(pm, &capsule, g.pill_x, g.pill_y, g.pill_w, g.pill_h, emerald_light, ctx.palette.success_emerald, 0.82 * g.match_tint * g.pill_alpha, dark_rim_w);
        }
        if g.miss_pulse > ACTIVE_EPSILON {
            paint::stroke(pm, &capsule, &paint::solid(ctx.palette.urgent_coral, 0.72 * g.miss_pulse * g.pill_alpha), dark_rim_w);
        }
        if self.state == ScanState::Scanning && !ctx.reduced_motion {
            draw_top_rim_glint(pm, (g.pill_x, g.pill_y, g.pill_w, g.pill_h, g.pill_r), g.elapsed, light_bg, g.pill_alpha, unit);
        }
    }

    fn draw_pill_glyph(&self, pm: &mut PixmapMut<'_>, g: &PillFrameGeometry, m: &PillMaterial, unit: f32, ctx: &PaintCtx<'_>) {
        let unit_r = g.pill_h * 0.44;
        let glyph_miss_dx = if unit_r > 0.0 { g.shake_x * 0.45 / unit_r } else { 0.0 };
        let check_w = (2.85 * unit).max(MIN_STROKE_PX);
        if g.check_raw >= CONVERGE_JOIN_THRESHOLD {
            draw_joined_checkmark(pm, (g.draw_cx, g.draw_cy), unit_r, check_w, m.ink, g.pill_alpha);
            return;
        }
        let source = self.modality_strokes(g.face_gaze_vec, glyph_miss_dx, g.elapsed, unit, ctx.reduced_motion);
        let targets = checkmark_target_strokes();
        for i in 0..3 {
            let t = if g.check_raw > 0.0 {
                let s = CONVERGE_STAGGER[i];
                ease_out_cubic(((g.check_raw - s) / (1.0 - s)).clamp(0.0, 1.0))
            } else {
                0.0
            };
            stroke_cubic(pm, CubicStroke::lerp(source.strokes[i], targets[i], t), (g.draw_cx, g.draw_cy), unit_r, lerp(source.widths[i], check_w, t).max(MIN_STROKE_PX), m.ink, lerp(source.alphas[i], 1.0, t) * g.pill_alpha);
        }
    }

    pub(super) fn draw_quiet_badge_dot(&self, pm: &mut PixmapMut<'_>, center: (f32, f32), radius: f32, ink: Color, ctx: &PaintCtx<'_>) {
        if !radius.is_finite() || radius <= 0.0 || !center.0.is_finite() || !center.1.is_finite() || !ctx.is_valid() {
            return;
        }
        let open = self.open();
        if open <= ACTIVE_EPSILON { return; }
        let base_alpha = ctx.alpha.clamp(0.0, 1.0) * open;
        let dot_alpha = if self.state == ScanState::Matched {
            base_alpha * (1.0 - self.check_progress() * QUIET_DOT_DISSOLVE_RATE).clamp(0.0, 1.0)
        } else {
            base_alpha
        };
        if dot_alpha <= ACTIVE_EPSILON { return; }
        let breathe = if self.uses_scan_pose(ctx.reduced_motion) { 1.0 + 0.14 * (self.scan_elapsed * 2.8).sin() } else { 1.0 };
        let (cx, cy) = center;
        let dot_r = (radius * 0.30 * breathe).max(1.6 * ctx.scale);
        paint::fill(pm, &paint::circle(cx, cy, dot_r), &paint::solid(ink, dot_alpha * 0.92));
        paint::stroke(pm, &paint::circle(cx, cy, radius * 0.78), &paint::solid(ink, dot_alpha * 0.44), (1.5 * ctx.scale).max(MIN_STROKE_PX));
    }

    fn miss_shake_px(&self, unit: f32, reduced_motion: bool) -> f32 {
        let pulse = self.miss_pulse();
        if reduced_motion || (!self.from_miss && self.state != ScanState::Missed) || pulse <= PILL_VISIBLE_EPSILON {
            return 0.0;
        }
        let mt = self.miss_elapsed;
        let wave = (mt * 52.359_88).sin() * (-mt * 9.0).exp() * pulse;
        (wave * 9.6 * unit).clamp(-PILL_MAX_SHAKE_PX * unit, PILL_MAX_SHAKE_PX * unit)
    }

    fn modality_strokes(&self, face_gaze: (f32, f32), miss_dx: f32, elapsed: f32, unit: f32, reduced_motion: bool) -> ModalityStrokes {
        match self.modality {
            ScanModality::Face => self.face_strokes(face_gaze, miss_dx, elapsed, unit, reduced_motion),
            ScanModality::Fingerprint => self.fingerprint_strokes(miss_dx, elapsed, unit, reduced_motion),
            ScanModality::SecurityKey => self.security_key_strokes(miss_dx, elapsed, unit, reduced_motion),
            ScanModality::Generic => self.generic_strokes(miss_dx, elapsed, unit, reduced_motion),
        }
    }

    fn face_strokes(&self, (gx, gy): (f32, f32), miss_dx: f32, elapsed: f32, unit: f32, reduced_motion: bool) -> ModalityStrokes {
        let smile = self.smile();
        let blink = if self.uses_scan_pose(reduced_motion) {
            if self.state == ScanState::Scanning { face_blink(elapsed) } else { lerp(face_blink(elapsed), 1.0, smoothstep(0.0, FACE_MATCH_RECENTER_SMILE, smile)) }
        } else {
            1.0
        };
        let miss_narrow = self.miss_pulse();
        let (eye_dx, eye_dy) = (gx * 0.30 + miss_dx, gy * 0.14);
        let mut eyes = [CubicStroke::line((0.0, 0.0), (0.0, 0.0)); 2];
        for (idx, sx) in [-1.0f32, 1.0].into_iter().enumerate() {
            let (far, near) = ((sx * gx).max(0.0), (-sx * gx).max(0.0));
            let ex = sx * 0.46 * (1.0 - 0.12 * far) + eye_dx;
            let ey = -0.22 + eye_dy;
            let hh = 0.14 * (1.0 - 0.08 * far + 0.06 * near) * blink;
            let scan_eye = if idx == 0 { CubicStroke::line((ex, ey - hh), (ex, ey + hh)) } else { CubicStroke::line((ex, ey + hh), (ex, ey - hh)) };
            let miss_eye = CubicStroke::quad((ex - 0.13, ey), (ex, ey - 0.14 * 0.34), (ex + 0.13, ey));
            let joy_eye = CubicStroke::quad((ex - 0.16, ey + 0.16 * 0.32), (ex, ey - 0.16), (ex + 0.16, ey + 0.16 * 0.32));
            eyes[idx] = CubicStroke::lerp(CubicStroke::lerp(scan_eye, miss_eye, miss_narrow), joy_eye, smile);
        }
        let (mx, my) = (gx * 0.36 + miss_dx, 0.32 + gy * 0.15);
        let mouth_quad = |hw: f32, end_dy: f32, ctrl_dy: f32| CubicStroke::quad((mx - hw, my + end_dy), (mx, my + ctrl_dy), (mx + hw, my + end_dy));
        let mouth = CubicStroke::lerp(CubicStroke::lerp(mouth_quad(0.25, -0.02, 0.15), mouth_quad(0.21, 0.03, 0.02), miss_narrow), mouth_quad(0.34, -0.07, 0.24), smile);
        let (eye_w, mouth_w) = ((3.2 * unit).max(MIN_STROKE_PX), (2.45 * unit).max(MIN_STROKE_PX));
        ModalityStrokes { strokes: [eyes[0], eyes[1], mouth], widths: [eye_w, eye_w, mouth_w], alphas: [1.0, 1.0, 0.96] }
    }

    fn fingerprint_strokes(&self, miss_dx: f32, elapsed: f32, unit: f32, reduced_motion: bool) -> ModalityStrokes {
        let base_w = (2.35 * unit).max(MIN_STROKE_PX);
        let ridges = std::array::from_fn(|i| CubicStroke::from_shifted_points(FINGERPRINT_RIDGES[i], miss_dx));
        let (mut alphas, mut widths) = ([0.90; 3], [base_w; 3]);
        if self.uses_scan_pose(reduced_motion) {
            for i in 0..3 {
                let phase = (elapsed / 1.25 - (2 - i) as f32 * 0.24).rem_euclid(1.0);
                let pulse = 0.5 - 0.5 * (phase * std::f32::consts::TAU).cos();
                alphas[i] = 0.52 + 0.48 * pulse;
                widths[i] = base_w * (0.94 + 0.12 * pulse);
            }
        }
        ModalityStrokes { strokes: ridges, widths, alphas }
    }

    fn security_key_strokes(&self, miss_dx: f32, elapsed: f32, unit: f32, reduced_motion: bool) -> ModalityStrokes {
        let base_w = (2.4 * unit).max(MIN_STROKE_PX);
        let (inner_shift, outer_shift, inner_alpha, outer_alpha) = if self.uses_scan_pose(reduced_motion) {
            let w1 = (std::f32::consts::PI * (elapsed / 1.3).rem_euclid(1.0)).sin();
            let w2 = (std::f32::consts::PI * (elapsed / 1.3 - 0.30).rem_euclid(1.0)).sin();
            (w1 * 0.07, w2 * 0.07, 0.46 + 0.54 * w1, 0.46 + 0.54 * w2)
        } else {
            (0.0, 0.0, 0.88, 0.72)
        };
        ModalityStrokes {
            strokes: [
                CubicStroke::from_shifted_points(SECURITY_KEY_CAP, miss_dx),
                CubicStroke::from_shifted_points(SECURITY_KEY_INNER_ARC, miss_dx + inner_shift),
                CubicStroke::from_shifted_points(SECURITY_KEY_OUTER_ARC, miss_dx + outer_shift),
            ],
            widths: [base_w, base_w * 0.94, base_w * 0.90],
            alphas: [1.0, inner_alpha, outer_alpha],
        }
    }

    fn generic_strokes(&self, miss_dx: f32, elapsed: f32, unit: f32, reduced_motion: bool) -> ModalityStrokes {
        let base_w = (2.45 * unit).max(MIN_STROKE_PX);
        let active = self.uses_scan_pose(reduced_motion);
        let theta = if active { elapsed * 1.85 } else { 0.0 };
        let r = 0.42 * if active { 1.0 + 0.06 * (elapsed * 2.6).sin() } else { 1.0 };
        let step = std::f32::consts::TAU / 3.0;
        let mut strokes = [CubicStroke::line((0.0, 0.0), (0.0, 0.0)); 3];
        let mut alphas = [0.90; 3];
        for i in 0..3 {
            let a0 = theta + i as f32 * step;
            strokes[i] = CubicStroke::circular_arc((miss_dx, 0.0), r, a0, a0 + 1.396_263_4);
            if active {
                alphas[i] = 0.68 + 0.32 * (0.5 + 0.5 * (elapsed * 2.6 + i as f32 * step).sin());
            }
        }
        ModalityStrokes { strokes, widths: [base_w; 3], alphas }
    }
}

struct PillFrameGeometry {
    draw_cx: f32,
    draw_cy: f32,
    pill_x: f32,
    pill_y: f32,
    pill_w: f32,
    pill_h: f32,
    pill_r: f32,
    face_gaze_vec: (f32, f32),
    shake_x: f32,
    match_tint: f32,
    miss_pulse: f32,
    check_raw: f32,
    elapsed: f32,
    pill_alpha: f32,
}

struct PillMaterial {
    fill: Color,
    fill_alpha: f32,
    effective_bg: Color,
    ink: Color,
}

fn sample_backdrop_behind_pill(pm: &PixmapMut<'_>, layout: PillLayout, palette: &MandaraPalette) -> (Color, f32) {
    let (w, h) = (pm.width() as i32, pm.height() as i32);
    if w == 0 || h == 0 {
        return (palette.surface_dim, srgb_luma(palette.surface_dim));
    }
    let view = pm.as_ref();
    let (half_w, half_h) = (PILL_SEARCH_WIDTH_PX * layout.unit * 0.5, PILL_HEIGHT_PX * layout.unit * 0.5);
    let (mut sr, mut sg, mut sb, mut count) = (0.0f32, 0.0f32, 0.0f32, 0u32);
    for &ny in &BACKDROP_SAMPLE_Y {
        let py = (layout.cy + ny * half_h).round() as i32;
        if !(0..h).contains(&py) { continue; }
        for &nx in &BACKDROP_SAMPLE_X {
            let px = (layout.cx + nx * half_w).round() as i32;
            if !(0..w).contains(&px) { continue; }
            let Some(pixel) = view.pixel(px as u32, py as u32) else { continue };
            let a = pixel.alpha();
            if a == 0 { continue; }
            let af = a as f32 / 255.0;
            sr += (pixel.red() as f32 / 255.0 / af).clamp(0.0, 1.0);
            sg += (pixel.green() as f32 / 255.0 / af).clamp(0.0, 1.0);
            sb += (pixel.blue() as f32 / 255.0 / af).clamp(0.0, 1.0);
            count += 1;
        }
    }
    if count == 0 {
        return (palette.surface_dim, srgb_luma(palette.surface_dim));
    }
    let inv = 1.0 / count as f32;
    let (r, g, b) = ((sr * inv).clamp(0.0, 1.0), (sg * inv).clamp(0.0, 1.0), (sb * inv).clamp(0.0, 1.0));
    let color = Color::from_rgba8((r * 255.0).round() as u8, (g * 255.0).round() as u8, (b * 255.0).round() as u8, u8::MAX);
    (color, (0.2126 * r + 0.7152 * g + 0.0722 * b).clamp(0.0, 1.0))
}

fn compute_pill_material(bg_sample: Color, light_bg: f32, palette: &MandaraPalette, match_tint: f32, miss_pulse: f32, is_matched: bool) -> PillMaterial {
    let light_surface = if srgb_luma(palette.surface_container_high) >= 0.65 {
        palette.surface_container_high
    } else {
        Color::oklch(0.96, 0.004, 240.0).mix(palette.surface_container_high, 0.12)
    };
    let dark_surface = if srgb_luma(palette.surface_container) <= 0.40 {
        palette.surface_container.mix(palette.surface_dim, 0.35)
    } else {
        Color::oklch(0.16, 0.012, 250.0).mix(palette.surface_container, 0.14)
    };
    let adaptive_fill = tint_over(tint_over(dark_surface, bg_sample, 0.16), tint_over(light_surface, bg_sample, 0.18), light_bg);
    let adaptive_alpha = lerp(0.88, 0.90, light_bg);
    let (fill, fill_alpha) = if is_matched || match_tint > ACTIVE_EPSILON {
        (mix_match_color(adaptive_fill, palette, match_tint), lerp(adaptive_alpha, 1.0, match_tint))
    } else if miss_pulse > ACTIVE_EPSILON {
        (tint_over(adaptive_fill, palette.urgent_coral, miss_pulse * 0.28), adaptive_alpha)
    } else {
        (adaptive_fill, adaptive_alpha)
    };
    let effective_bg = tint_over(bg_sample, fill, fill_alpha);
    let idle_ink = contrast_ink(effective_bg, palette.on_surface, palette);
    let ink = if is_matched || match_tint > ACTIVE_EPSILON { match_ink(effective_bg, idle_ink, palette, match_tint) } else { idle_ink };
    PillMaterial { fill, fill_alpha, effective_bg, ink }
}

fn draw_top_rim_glint(pm: &mut PixmapMut<'_>, (x, y, w, h, r): (f32, f32, f32, f32, f32), elapsed: f32, light_bg: f32, pill_alpha: f32, unit: f32) {
    if w <= 2.0 || h <= 2.0 { return; }
    let phase = (elapsed / 2.2).rem_euclid(1.0);
    let peak_alpha = lerp(0.52, 0.78, light_bg) * (std::f32::consts::PI * phase).sin() * pill_alpha;
    if peak_alpha <= PILL_VISIBLE_EPSILON { return; }
    let r = r.min(w * 0.5).min(h * 0.5).max(0.0);
    let k = r * BEZIER_CIRCLE_K;
    let mut pb = PathBuilder::new();
    pb.move_to(x, y + r);
    pb.cubic_to(x, y + r - k, x + r - k, y, x + r, y);
    pb.line_to(x + w - r, y);
    pb.cubic_to(x + w - r + k, y, x + w, y + r - k, x + w, y + r);
    let Some(path) = pb.finish() else { return };

    let s0 = (phase - 0.18).clamp(0.0, 1.0);
    let s1 = phase.clamp(s0, 1.0);
    let s2 = (phase + 0.18).clamp(s1, 1.0);
    let white = Color::oklch(1.0, 0.0, 0.0);
    let transparent = paint::skia(white, 0.0);
    let Some(shader) = LinearGradient::new(
        Point::from_xy(x, y),
        Point::from_xy(x + w, y),
        vec![GradientStop::new(s0, transparent), GradientStop::new(s1, paint::skia(white, peak_alpha)), GradientStop::new(s2, transparent)],
        SpreadMode::Pad,
        Transform::identity(),
    ) else { return };
    pm.stroke_path(&path, &Paint { shader, anti_alias: true, ..Paint::default() }, &round_stroke((1.35 * unit).max(MIN_STROKE_PX)), Transform::identity(), None);
}

#[derive(Copy, Clone, Debug)]
struct CubicStroke {
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    p3: (f32, f32),
}

impl CubicStroke {
    fn from_shifted_points(pts: [(f32, f32); 4], dx: f32) -> Self {
        Self { p0: (pts[0].0 + dx, pts[0].1), p1: (pts[1].0 + dx, pts[1].1), p2: (pts[2].0 + dx, pts[2].1), p3: (pts[3].0 + dx, pts[3].1) }
    }
    fn line(a: (f32, f32), b: (f32, f32)) -> Self {
        Self { p0: a, p1: lerp_pt(a, b, 1.0 / 3.0), p2: lerp_pt(a, b, 2.0 / 3.0), p3: b }
    }
    fn quad(p0: (f32, f32), q: (f32, f32), p2: (f32, f32)) -> Self {
        Self { p0, p1: ((p0.0 + 2.0 * q.0) / 3.0, (p0.1 + 2.0 * q.1) / 3.0), p2: ((p2.0 + 2.0 * q.0) / 3.0, (p2.1 + 2.0 * q.1) / 3.0), p3: p2 }
    }
    fn circular_arc((cx, cy): (f32, f32), r: f32, a0: f32, a1: f32) -> Self {
        let k = (4.0 / 3.0) * ((a1 - a0) * 0.25).tan();
        let ((s0, c0), (s1, c1)) = (a0.sin_cos(), a1.sin_cos());
        let (p0, p3) = ((cx + r * c0, cy + r * s0), (cx + r * c1, cy + r * s1));
        Self { p0, p1: (p0.0 - k * r * s0, p0.1 + k * r * c0), p2: (p3.0 + k * r * s1, p3.1 - k * r * c1), p3 }
    }
    fn lerp(a: Self, b: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        Self { p0: lerp_pt(a.p0, b.p0, t), p1: lerp_pt(a.p1, b.p1, t), p2: lerp_pt(a.p2, b.p2, t), p3: lerp_pt(a.p3, b.p3, t) }
    }
}

struct ModalityStrokes {
    strokes: [CubicStroke; 3],
    widths: [f32; 3],
    alphas: [f32; 3],
}

fn checkmark_target_strokes() -> [CubicStroke; 3] {
    [CubicStroke::line(CHECK_A, CHECK_B), CubicStroke::line(CHECK_M, CHECK_C), CubicStroke::line(CHECK_B, CHECK_M)]
}

fn round_stroke(width: f32) -> Stroke {
    Stroke { width, line_cap: LineCap::Round, line_join: LineJoin::Round, ..Stroke::default() }
}

fn stroke_round(pm: &mut PixmapMut<'_>, path: Option<Path>, color: Color, alpha: f32, width: f32) {
    if let Some(path) = path {
        pm.stroke_path(&path, &paint::solid(color, alpha.clamp(0.0, 1.0)), &round_stroke(width), Transform::identity(), None);
    }
}

fn stroke_cubic(pm: &mut PixmapMut<'_>, s: CubicStroke, (cx, cy): (f32, f32), unit_r: f32, width: f32, color: Color, alpha: f32) {
    if unit_r <= 0.0 || width <= 0.0 || alpha <= PILL_VISIBLE_EPSILON { return; }
    let map = |(nx, ny): (f32, f32)| (cx + nx * unit_r, cy + ny * unit_r);
    let (p0, p1, p2, p3) = (map(s.p0), map(s.p1), map(s.p2), map(s.p3));
    let mut pb = PathBuilder::new();
    pb.move_to(p0.0, p0.1);
    pb.cubic_to(p1.0, p1.1, p2.0, p2.1, p3.0, p3.1);
    stroke_round(pm, pb.finish(), color, alpha, width);
}

fn draw_joined_checkmark(pm: &mut PixmapMut<'_>, (cx, cy): (f32, f32), unit_r: f32, width: f32, color: Color, alpha: f32) {
    if unit_r <= 0.0 || width <= 0.0 || alpha <= PILL_VISIBLE_EPSILON { return; }
    let map = |(nx, ny): (f32, f32)| (cx + nx * unit_r, cy + ny * unit_r);
    let (a, b, c) = (map(CHECK_A), map(CHECK_B), map(CHECK_C));
    let mut pb = PathBuilder::new();
    pb.move_to(a.0, a.1);
    pb.line_to(b.0, b.1);
    pb.line_to(c.0, c.1);
    stroke_round(pm, pb.finish(), color, alpha, width);
}

fn lerp(a: f32, b: f32, t: f32) -> f32 { a + (b - a) * t.clamp(0.0, 1.0) }
fn lerp_pt(a: (f32, f32), b: (f32, f32), t: f32) -> (f32, f32) { (lerp(a.0, b.0, t), lerp(a.1, b.1, t)) }
fn ease_out_cubic(t: f32) -> f32 { let inv = 1.0 - t.clamp(0.0, 1.0); 1.0 - inv * inv * inv }

fn step_unit(edge0: f32, edge1: f32, x: f32) -> f32 {
    let span = edge1 - edge0;
    if span <= f32::EPSILON { if x >= edge1 { 1.0 } else { 0.0 } } else { ((x - edge0) / span).clamp(0.0, 1.0) }
}

fn smoothstep(edge0: f32, edge1: f32, x: f32) -> f32 {
    let t = step_unit(edge0, edge1, x);
    t * t * (3.0 - 2.0 * t)
}

fn smootherstep(edge0: f32, edge1: f32, x: f32) -> f32 {
    let t = step_unit(edge0, edge1, x);
    t * t * t * (t * (t * 6.0 - 15.0) + 10.0)
}

fn match_pop_scale(check: f32, reduced_motion: bool) -> f32 {
    if reduced_motion || check <= 0.0 || check >= 1.0 { return 1.0; }
    1.0 + PILL_MATCH_POP_AMPLITUDE * (std::f32::consts::PI * check.powf(PILL_MATCH_POP_EXPONENT)).sin()
}

fn face_search_gaze(elapsed: f32) -> (f32, f32) {
    if elapsed <= 0.0 { return (0.0, -0.14); }
    let u = (elapsed % FACE_GAZE_PERIOD_SECS) / FACE_GAZE_PERIOD_SECS;
    let (gx, gy) = if u < 0.16 {
        let t = smootherstep(0.0, 0.16, u);
        (lerp(0.0, -0.68, t), lerp(-0.14, 0.04, t))
    } else if u < 0.28 {
        (-0.68, 0.04)
    } else if u < 0.56 {
        let t = smootherstep(0.28, 0.56, u);
        (lerp(-0.68, 0.68, t), lerp(0.04, -0.04, t))
    } else if u < 0.68 {
        (0.68, -0.04)
    } else if u < 0.84 {
        let t = smootherstep(0.68, 0.84, u);
        (lerp(0.68, 0.0, t), lerp(-0.04, -0.12, t))
    } else {
        (0.0, lerp(-0.12, -0.14, smootherstep(0.84, 1.0, u)))
    };
    (gx.clamp(-1.0, 1.0), gy.clamp(-1.0, 1.0))
}

fn face_blink(elapsed: f32) -> f32 {
    if elapsed < 0.0 { return 1.0; }
    let phase = elapsed % FACE_GAZE_PERIOD_SECS;
    if (FACE_BLINK_START_SECS..FACE_BLINK_START_SECS + FACE_BLINK_DURATION_SECS).contains(&phase) {
        let u = ((phase - FACE_BLINK_START_SECS) / FACE_BLINK_DURATION_SECS).clamp(0.0, 1.0);
        (1.0 - 0.92 * (std::f32::consts::PI * u).sin()).clamp(0.08, 1.0)
    } else {
        1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mandara_config::desktop::LockDesign;
    use tiny_skia::Pixmap;

    const ALL_MODALITIES: [ScanModality; 4] = [ScanModality::Face, ScanModality::Fingerprint, ScanModality::SecurityKey, ScanModality::Generic];

    fn non_empty_pixels(pm: &Pixmap) -> usize { pm.pixels().iter().filter(|p| p.alpha() > 0).count() }

    fn filled_pixmap(w: u32, h: u32, rgba: [u8; 4]) -> Pixmap {
        let mut pm = Pixmap::new(w, h).unwrap();
        pm.fill(tiny_skia::Color::from_rgba8(rgba[0], rgba[1], rgba[2], rgba[3]));
        pm
    }

    fn design_palette(design: LockDesign, dark: bool) -> MandaraPalette {
        if let Some(tokens) = design.tokens() && let Some(theme) = mandara_theme::catalog::find(tokens.preset) {
            let mut p = theme.palette(!tokens.light);
            if let Ok(accent) = Color::from_hex(tokens.accent) { p.primary = accent; p.rederive_accents(); }
            if design == LockDesign::Meridian { p.on_surface_variant = p.on_surface; }
            return p;
        }
        mandara_theme::engine::default_palette(dark)
    }

    fn pixel_diff_outside_rect(before: &Pixmap, after: &Pixmap, rect: DamageRect) -> Option<(u32, u32)> {
        let (x1, y1) = (rect.x.saturating_add(rect.width), rect.y.saturating_add(rect.height));
        for y in 0..before.height() {
            for x in 0..before.width() {
                if !(!rect.is_empty() && x >= rect.x && x < x1 && y >= rect.y && y < y1) && before.pixel(x, y) != after.pixel(x, y) {
                    return Some((x, y));
                }
            }
        }
        None
    }

    fn assert_strokes_close(modality: ScanModality, a: &ModalityStrokes, b: &ModalityStrokes, tol: f32) {
        for i in 0..3 {
            let (sa, sb) = (a.strokes[i], b.strokes[i]);
            for (pa, pb) in [(sa.p0, sb.p0), (sa.p1, sb.p1), (sa.p2, sb.p2), (sa.p3, sb.p3)] {
                assert!((pa.0 - pb.0).abs() < tol && (pa.1 - pb.1).abs() < tol, "{modality:?} stroke {i} jumped {pa:?} -> {pb:?}");
            }
            assert!((a.widths[i] - b.widths[i]).abs() < tol && (a.alphas[i] - b.alphas[i]).abs() < tol);
        }
    }

    fn step_until(scan: &mut ScanIndicator, mut now: Instant, end: Instant, step_ms: u64) -> bool {
        let mut finished = false;
        while now < end {
            let next = (now + Duration::from_millis(step_ms)).min(end);
            finished |= scan.step(next.saturating_duration_since(now).as_secs_f32(), next, false).hold_just_finished;
            now = next;
        }
        finished
    }

    fn make_scan(modality: ScanModality, state: ScanState, open: f32, elapsed: f32) -> ScanIndicator {
        let mut s = ScanIndicator::new();
        s.begin_scan(modality, false);
        s.state = state;
        s.open.snap_to(open);
        s.scan_elapsed = elapsed;
        s
    }

    #[test]
    fn compact_pill_shadow_clears_material_you_date_top() {
        let shadow_bottom = PILL_COMPACT_TOP_PX + PILL_HEIGHT_PX + PILL_SHADOW_SPREAD_PX * PILL_SHADOW_BOTTOM_FACTOR;
        assert!(shadow_bottom < 64.0, "compact pill shadow bottom {shadow_bottom} must clear DATE_TOP (64.0)");
    }

    #[test]
    fn critical_springs_are_critically_damped_and_converge_within_match_holds() {
        assert!((OUTCOME_SPRING.damping_ratio() - 1.0).abs() < 1e-4);
        assert!((CHECK_SPRING.damping_ratio() - 1.0).abs() < 1e-4);
        assert!((MISS_RETRACT_SPRING.damping_ratio() - 1.0).abs() < 1e-4);

        let (t0, scale) = (Instant::now(), mandara_core::spring::time_scale());
        for (modality, base_hold) in [(ScanModality::Face, FACE_MATCH_HOLD), (ScanModality::Fingerprint, MATCH_HOLD), (ScanModality::SecurityKey, MATCH_HOLD), (ScanModality::Generic, MATCH_HOLD)] {
            let mut scan = make_scan(modality, ScanState::Scanning, 1.0, 0.0);
            scan.succeed(t0, false);
            step_until(&mut scan, t0, t0 + scale_duration(base_hold, scale), 8);
            assert!(1.0 - scan.match_tint() < 0.03 && scan.check_progress() >= 0.90, "{modality:?}");
        }
    }

    #[test]
    fn infer_modality_from_message_classifies_all_modalities_and_avoids_false_positives() {
        for msg in ["Look at the camera", "Identifying face...", "Facial recognition active", "Howdy: looking for a face", "Gaze infrared capture", "Checking webcam"] {
            assert_eq!(infer_modality_from_message(msg), Some(ScanModality::Face), "msg={msg}");
        }
        for msg in ["Place your right index finger on the fingerprint reader", "Touch the sensor", "Please touch   sensor to continue", "Place your thumb now", "pam_fprintd waiting", "Swipe across the reader"] {
            assert_eq!(infer_modality_from_message(msg), Some(ScanModality::Fingerprint), "msg={msg}");
        }
        for msg in ["Please touch the device.", "Touch your YubiKey", "Insert security key", "Waiting for FIDO2 token", "Verify FIDO passkey", "Touch the U2F hardware token", "Touch your key now", "Touch the key to confirm", "Insert hardware key"] {
            assert_eq!(infer_modality_from_message(msg), Some(ScanModality::SecurityKey), "msg={msg}");
        }
        for msg in ["Interface unavailable", "Clean the surface", "Authenticator required", "Touch screen to wake", "Verifying...", "Warten auf Fingerabdruck...", "جاري التحقق من الهوية...", "認証中..."] {
            assert_eq!(infer_modality_from_message(msg), None, "msg={msg}");
        }
    }

    #[test]
    fn match_hold_scales_inversely_with_motion_speed() {
        assert_eq!(match_hold_for_modality(ScanModality::Generic, 1.0), MATCH_HOLD);
        assert_eq!(match_hold_for_modality(ScanModality::Generic, 0.5), MATCH_HOLD * 2);
        assert_eq!(match_hold_for_modality(ScanModality::Generic, 2.0), MATCH_HOLD / 2);
        assert_eq!(match_hold_for_modality(ScanModality::Generic, 0.05), MATCH_HOLD * 4);
        assert_eq!(match_hold_for_modality(ScanModality::Generic, 10.0), MATCH_HOLD / 4);
        assert_eq!(match_hold_for_modality(ScanModality::Generic, f32::NAN), MATCH_HOLD);
        assert_eq!(match_hold_for_modality(ScanModality::Face, 1.0), FACE_MATCH_HOLD);
        assert_eq!(match_hold_for_modality(ScanModality::Face, 2.0), FACE_MATCH_HOLD / 2);
        assert_eq!(match_hold_for_modality(ScanModality::Fingerprint, 1.0), MATCH_HOLD);
    }

    #[test]
    fn state_machine_transitions_holds_cancel_and_reset() {
        let t0 = Instant::now();
        let mut scan = ScanIndicator::new();
        assert_eq!((scan.state(), scan.is_active(), scan.is_pill_visible()), (ScanState::Idle, false, false));

        scan.begin_scan(ScanModality::Face, false);
        assert_eq!((scan.state(), scan.modality()), (ScanState::Scanning, ScanModality::Face));
        let s1 = scan.step(0.016, t0 + Duration::from_millis(16), false);
        assert!(s1.animating && !s1.hold_just_finished && scan.open() > 0.0);

        let match_at = t0 + Duration::from_millis(160);
        scan.succeed(match_at, false);
        let scale = mandara_core::spring::time_scale();
        let (beat, hold) = (scale_duration(FACE_SMILE_BEAT, scale), scale_duration(FACE_MATCH_HOLD, scale));
        assert_eq!((scan.state(), scan.hold_deadline()), (ScanState::Matched, Some(match_at + hold)));

        scan.step(0.04, match_at + beat / 2, false);
        assert!(scan.smile() > 0.45 && scan.check_progress() == 0.0);
        assert!(step_until(&mut scan, match_at + beat / 2, match_at + hold, 8));
        assert!(scan.hold_deadline().is_none() && scan.check_progress() >= 0.90);

        scan.begin_scan(ScanModality::Fingerprint, false);
        scan.open.snap_to(1.0);
        let miss_at = match_at + hold;
        scan.miss(miss_at, false);
        let miss_hold = scale_duration(MISS_SHAKE_HOLD, scale);
        assert!(scan.step(0.016, miss_at + miss_hold / 2, false).animating);
        assert_eq!((scan.state(), scan.miss_pulse()), (ScanState::Missed, 1.0));

        let mut t = miss_at + miss_hold;
        for _ in 0..200 {
            t += Duration::from_millis(12);
            scan.step(0.012, t, false);
            if scan.state() == ScanState::Idle { break; }
        }
        assert_eq!((scan.state(), scan.open(), scan.miss_pulse(), scan.is_pill_visible()), (ScanState::Idle, 0.0, 0.0, false));

        scan.begin_scan(ScanModality::SecurityKey, false);
        scan.set_modality(ScanModality::Generic);
        assert_eq!(scan.modality(), ScanModality::Generic);
        scan.cancel(true);
        assert_eq!((scan.state(), scan.is_pill_visible()), (ScanState::Idle, false));

        scan.begin_scan(ScanModality::Face, false);
        scan.open.snap_to(1.0);
        scan.reset();
        assert_eq!((scan.state(), scan.open()), (ScanState::Idle, 0.0));
    }

    #[test]
    fn reduced_motion_skips_holds_stays_static_and_never_animates() {
        let t0 = Instant::now();
        let mut scan = ScanIndicator::new();

        scan.begin_scan(ScanModality::Face, true);
        let s = scan.step(0.016, t0 + Duration::from_millis(16), true);
        assert_eq!((scan.open(), s.animating, s.hold_just_finished), (1.0, false, false));

        scan.succeed(t0 + Duration::from_millis(32), true);
        assert_eq!((scan.state(), scan.check_progress(), scan.match_tint(), scan.hold_deadline()), (ScanState::Matched, 1.0, 1.0, None));
        assert!(!scan.step(0.016, t0 + Duration::from_millis(48), true).animating);

        let miss_at = t0 + Duration::from_millis(64);
        scan.miss(miss_at, true);
        assert!(!scan.step(0.016, miss_at + Duration::from_millis(32), true).animating);
        assert_eq!((scan.state(), scan.open(), scan.miss_pulse()), (ScanState::Missed, 1.0, 1.0));

        let after_hold = miss_at + scale_duration(MISS_SHAKE_HOLD, mandara_core::spring::time_scale());
        assert!(!scan.step(0.016, after_hold, true).animating);
        assert_eq!((scan.state(), scan.is_pill_visible()), (ScanState::Idle, false));
    }

    #[test]
    fn idle_paints_zero_pixels_and_returns_empty_bounds() {
        let palette = mandara_theme::engine::default_palette(true);
        let ctx = PaintCtx { palette: &palette, alpha: 1.0, scale: 1.0, reduced_motion: false };
        let layout = PillLayout { cx: 120.0, cy: 60.0, unit: 1.0 };
        let scan = ScanIndicator::new();
        assert_eq!(scan.pill_bounds(layout, (240, 120)), DamageRect::EMPTY);
        let mut pm = Pixmap::new(240, 120).unwrap();
        scan.draw_floating_pill(&mut pm.as_mut(), layout, &ctx);
        assert_eq!(non_empty_pixels(&pm), 0);
    }

    #[test]
    fn adaptive_glass_meets_wcag_aa_on_black_mid_and_white_backdrops_and_coral_miss_stays_warm() {
        let backdrops = [
            ("pure_black", [0, 0, 0, 255]), ("worst_mid_grey", [118, 118, 118, 255]),
            ("mid_grey", [128, 128, 128, 255]), ("pure_white", [255, 255, 255, 255]),
            ("cool_light", [234, 240, 245, 255]), ("pure_red", [255, 0, 0, 255]),
            ("pure_green", [0, 255, 0, 255]), ("pure_blue", [0, 0, 255, 255]), ("pure_yellow", [255, 255, 0, 255]),
        ];
        let mut palettes = vec![mandara_theme::engine::default_palette(true), mandara_theme::engine::default_palette(false)];
        for design in LockDesign::ALL {
            palettes.push(design_palette(design, true));
            palettes.push(design_palette(design, false));
        }
        let layout = PillLayout { cx: 100.0, cy: 60.0, unit: 1.0 };
        for p in &palettes {
            for &(bg_label, rgba) in &backdrops {
                let mut pm = filled_pixmap(200, 120, rgba);
                let (bg_sample, luma) = sample_backdrop_behind_pill(&pm.as_mut(), layout, p);
                let light_bg = smoothstep(BACKDROP_LIGHT_START, BACKDROP_LIGHT_END, luma);
                for (state_label, match_tint, miss_pulse, is_matched) in [("scanning", 0.0f32, 0.0f32, false), ("match_mid", 0.5, 0.0, true), ("match_full", 1.0, 0.0, true), ("miss_full", 0.0, 1.0, false)] {
                    let mat = compute_pill_material(bg_sample, light_bg, p, match_tint, miss_pulse, is_matched);
                    let ratio = mat.ink.contrast_ratio(mat.effective_bg);
                    assert!(ratio >= WCAG_AA_CONTRAST, "bg={bg_label} state={state_label}: contrast {ratio:.2}");
                }
                if luma > 0.8 {
                    let s = compute_pill_material(bg_sample, light_bg, p, 0.0, 1.0, false).fill.to_srgba();
                    assert!(s.red > s.green, "bg={bg_label}: coral miss fill must stay warm");
                }
            }
        }
    }

    #[test]
    fn pill_bounds_contains_every_drawn_pixel_across_modalities_states_themes_and_scales() {
        let blink_mid = FACE_BLINK_START_SECS + FACE_BLINK_DURATION_SECS * 0.5;
        let palettes = [design_palette(LockDesign::Mandara, true), design_palette(LockDesign::Meridian, false)];
        let states = [
            (ScanState::Scanning, false, 0.25f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32),
            (ScanState::Scanning, false, 1.0, FACE_GAZE_PERIOD_SECS * 0.22, 0.0, 0.0, 0.0, 0.0, 0.0),
            (ScanState::Scanning, false, 1.0, FACE_GAZE_PERIOD_SECS * 0.62, 0.0, 0.0, 0.0, 0.0, 0.0),
            (ScanState::Scanning, false, 1.0, blink_mid, 0.0, 0.0, 0.0, 0.0, 0.0),
            (ScanState::Idle, false, 0.65, FACE_GAZE_PERIOD_SECS * 0.22, 0.0, 0.0, 0.0, 0.0, 0.0),
            (ScanState::Matched, false, 1.0, 0.0, 1.0, 0.0, 0.35, 0.0, 0.0),
            (ScanState::Matched, false, 1.0, 0.0, 1.0, 0.72, 0.85, 0.0, 0.0),
            (ScanState::Matched, false, 1.0, 0.0, 1.0, 1.0, 1.0, 0.0, 0.0),
            (ScanState::Missed, true, 1.0, 0.0, 0.0, 0.0, 0.0, 0.03, 1.0),
            (ScanState::Idle, true, 0.7, 0.0, 0.0, 0.0, 0.0, 0.03, 0.7),
        ];

        for (scale, unit) in [(0.75f32, 0.75f32), (1.0, 1.0), (1.25, 1.25), (1.5, 1.5), (2.0, 2.0), (1.0, 2.0), (2.0, 1.333)] {
            let max_s = scale.max(unit);
            let (surf_w, surf_h) = ((320.0 * max_s).ceil() as u32, (180.0 * max_s).ceil() as u32);
            let layout = PillLayout { cx: surf_w as f32 * 0.5, cy: surf_h as f32 * 0.5, unit };
            for (dark_idx, palette) in palettes.iter().enumerate() {
                let base_pm = filled_pixmap(surf_w, surf_h, if dark_idx == 0 { [18, 22, 30, 255] } else { [244, 246, 248, 255] });
                for modality in ALL_MODALITIES {
                    for reduced in [false, true] {
                        let ctx = PaintCtx { palette, alpha: 1.0, scale, reduced_motion: reduced };
                        for &(state, from_miss, open_v, scan_t, smile_v, check_v, match_v, miss_t, miss_v) in &states {
                            let mut scan = make_scan(modality, state, open_v, scan_t);
                            scan.from_miss = from_miss;
                            scan.smile.snap_to(smile_v);
                            scan.check.snap_to(check_v);
                            scan.match_tint.snap_to(match_v);
                            scan.miss_elapsed = miss_t;
                            scan.miss_pulse.snap_to(miss_v);

                            let rect = scan.pill_bounds(layout, (surf_w, surf_h));
                            assert!(!rect.is_empty());
                            let mut pm = base_pm.clone();
                            scan.draw_floating_pill(&mut pm.as_mut(), layout, &ctx);
                            assert_ne!(pm.data(), base_pm.data());
                            if let Some((ox, oy)) = pixel_diff_outside_rect(&base_pm, &pm, rect) {
                                panic!("pixel ({ox}, {oy}) overflowed {rect:?} for {modality:?} {state:?} scale={scale} unit={unit} reduced={reduced}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn bezier_convergence_is_continuous_and_joins_cleanly_at_threshold() {
        let targets = checkmark_target_strokes();
        assert_eq!((targets[0].p0, targets[0].p3, targets[2].p0, targets[2].p3, targets[1].p0, targets[1].p3), (CHECK_A, CHECK_B, CHECK_B, CHECK_M, CHECK_M, CHECK_C));

        let palette = mandara_theme::engine::default_palette(true);
        let ctx = PaintCtx { palette: &palette, alpha: 1.0, scale: 1.0, reduced_motion: false };
        let layout = PillLayout { cx: 100.0, cy: 60.0, unit: 1.0 };
        for modality in ALL_MODALITIES {
            let mut scan = make_scan(modality, ScanState::Matched, 1.0, 0.0);
            scan.smile.snap_to(1.0);
            scan.match_tint.snap_to(1.0);
            for check_v in [0.0f32, 0.35, 0.72, 0.95, 0.96, 1.0] {
                scan.check.snap_to(check_v);
                let mut pm = filled_pixmap(200, 120, [16, 18, 24, 255]);
                let before = pm.data().to_vec();
                scan.draw_floating_pill(&mut pm.as_mut(), layout, &ctx);
                assert_ne!(pm.data(), before.as_slice());
            }
        }
    }

    #[test]
    fn non_finite_and_zero_size_inputs_are_clean_noops() {
        let palette = mandara_theme::engine::default_palette(true);
        let scan = make_scan(ScanModality::Face, ScanState::Scanning, 1.0, 0.0);
        for bad in [0.0f32, -5.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let bad_layout = PillLayout { cx: 64.0, cy: 64.0, unit: bad };
            assert_eq!(scan.pill_bounds(bad_layout, (128, 128)), DamageRect::EMPTY);
            let ctx = PaintCtx { palette: &palette, alpha: 1.0, scale: 1.0, reduced_motion: false };
            let mut pm = Pixmap::new(128, 128).unwrap();
            scan.draw_floating_pill(&mut pm.as_mut(), bad_layout, &ctx);
            scan.draw_quiet_badge_dot(&mut pm.as_mut(), (64.0, 64.0), bad, palette.on_surface, &ctx);
            draw_progressive_check(&mut pm.as_mut(), (64.0, 64.0), bad, 1.0, palette.on_surface, &ctx);
            scan.draw_floating_pill(&mut pm.as_mut(), PillLayout { cx: 64.0, cy: 64.0, unit: 1.0 }, &PaintCtx { scale: bad, ..ctx });
            assert_eq!(non_empty_pixels(&pm), 0);
        }
        let mut pm = Pixmap::new(16, 16).unwrap();
        let (fallback, luma) = sample_backdrop_behind_pill(&pm.as_mut(), PillLayout { cx: 8.0, cy: 8.0, unit: 1.0 }, &palette);
        assert!(fallback == palette.surface_dim && luma.is_finite());
        assert_eq!(tint_over(palette.surface_dim, palette.urgent_coral, f32::NAN), palette.surface_dim);
    }

    #[test]
    fn quiet_badge_dot_and_progressive_check_paint_pixels() {
        let palette = mandara_theme::engine::default_palette(true);
        let ctx = PaintCtx { palette: &palette, alpha: 1.0, scale: 1.0, reduced_motion: false };
        let mut scan = make_scan(ScanModality::Face, ScanState::Scanning, 1.0, 0.0);

        let mut pm_scan = Pixmap::new(64, 64).unwrap();
        scan.draw_quiet_badge_dot(&mut pm_scan.as_mut(), (32.0, 32.0), 12.0, palette.on_primary, &ctx);
        assert!(non_empty_pixels(&pm_scan) > 0);

        scan.succeed(Instant::now(), true);
        let mut pm_match = Pixmap::new(64, 64).unwrap();
        scan.draw_quiet_badge_dot(&mut pm_match.as_mut(), (32.0, 32.0), 12.0, palette.on_primary, &ctx);
        assert_eq!(non_empty_pixels(&pm_match), 0);

        for prog in [0.2f32, 0.6, 1.0] {
            let mut pm_chk = Pixmap::new(64, 64).unwrap();
            draw_progressive_check(&mut pm_chk.as_mut(), (32.0, 32.0), 10.0, prog, palette.on_primary, &ctx);
            assert!(non_empty_pixels(&pm_chk) > 0);
        }
    }

    #[test]
    fn quiet_badge_dot_never_draws_checkmark_during_matched() {
        let palette = mandara_theme::engine::default_palette(true);
        let ctx = PaintCtx { palette: &palette, alpha: 1.0, scale: 1.0, reduced_motion: false };

        let mut matched = make_scan(ScanModality::Face, ScanState::Matched, 1.0, 0.0);
        matched.check.snap_to(0.5);
        let mut pm_matched = Pixmap::new(64, 64).unwrap();
        matched.draw_quiet_badge_dot(&mut pm_matched.as_mut(), (32.0, 32.0), 12.0, palette.on_primary, &ctx);
        assert!(non_empty_pixels(&pm_matched) > 0);

        let reference_dot = make_scan(ScanModality::Face, ScanState::Scanning, 1.0, 0.0);
        let ref_ctx = PaintCtx { alpha: (1.0 - 0.5 * QUIET_DOT_DISSOLVE_RATE).clamp(0.0, 1.0), reduced_motion: true, ..ctx };
        let mut pm_ref = Pixmap::new(64, 64).unwrap();
        reference_dot.draw_quiet_badge_dot(&mut pm_ref.as_mut(), (32.0, 32.0), 12.0, palette.on_primary, &ref_ctx);
        assert_eq!(pm_matched.data(), pm_ref.data());
    }

    #[test]
    fn scanning_to_matched_is_c0_continuous_across_all_four_modalities() {
        let palette = mandara_theme::engine::default_palette(true);
        let ctx = PaintCtx { palette: &palette, alpha: 1.0, scale: 1.0, reduced_motion: false };
        let layout = PillLayout { cx: 160.0, cy: 60.0, unit: 1.0 };

        for (modality, elapsed) in [
            (ScanModality::Face, FACE_GAZE_PERIOD_SECS * 0.22),
            (ScanModality::Face, FACE_BLINK_START_SECS + FACE_BLINK_DURATION_SECS * 0.5),
            (ScanModality::Fingerprint, 1.0),
            (ScanModality::SecurityKey, 1.0),
            (ScanModality::Generic, 1.0),
        ] {
            let scanning = make_scan(modality, ScanState::Scanning, 1.0, elapsed);
            let matched = make_scan(modality, ScanState::Matched, 1.0, elapsed);
            let g_scan = scanning.pill_frame_geometry(layout, &ctx).expect("scanning");
            let g_match = matched.pill_frame_geometry(layout, &ctx).expect("matched");
            assert!((g_scan.draw_cx - g_match.draw_cx).abs() < 1e-5 && (g_scan.draw_cy - g_match.draw_cy).abs() < 1e-5);
            assert!((g_scan.pill_w - g_match.pill_w).abs() < 1e-5 && (g_scan.pill_h - g_match.pill_h).abs() < 1e-5);
            let s_scan = scanning.modality_strokes(g_scan.face_gaze_vec, 0.0, elapsed, layout.unit, false);
            let s_match = matched.modality_strokes(g_match.face_gaze_vec, 0.0, elapsed, layout.unit, false);
            assert_strokes_close(modality, &s_scan, &s_match, 1e-5);
        }
        let (p98, p99, p995, p100) = (match_pop_scale(0.98, false), match_pop_scale(0.99, false), match_pop_scale(0.995, false), match_pop_scale(1.0, false));
        assert!(p98 > p99 && p99 > p995 && p995 > p100 && p100 == 1.0 && match_pop_scale(0.0, false) == 1.0);
    }

    #[test]
    fn cancel_mid_scan_is_c0_continuous_while_retracting() {
        let palette = mandara_theme::engine::default_palette(true);
        let ctx = PaintCtx { palette: &palette, alpha: 1.0, scale: 1.0, reduced_motion: false };
        let layout = PillLayout { cx: 160.0, cy: 60.0, unit: 1.0 };
        let t0 = Instant::now();

        for (modality, elapsed) in [
            (ScanModality::Face, FACE_GAZE_PERIOD_SECS * 0.22),
            (ScanModality::Face, FACE_BLINK_START_SECS + FACE_BLINK_DURATION_SECS * 0.5),
            (ScanModality::Fingerprint, 0.45),
            (ScanModality::SecurityKey, 0.45),
            (ScanModality::Generic, 1.0),
        ] {
            let mut scan = make_scan(modality, ScanState::Scanning, 1.0, elapsed);
            let g_before = scan.pill_frame_geometry(layout, &ctx).expect("before cancel");
            let s_before = scan.modality_strokes(g_before.face_gaze_vec, 0.0, g_before.elapsed, layout.unit, false);

            scan.cancel(false);
            assert_eq!((scan.state(), scan.is_pill_visible()), (ScanState::Idle, true));
            let g_at_cancel = scan.pill_frame_geometry(layout, &ctx).expect("at cancel");
            assert!((g_before.draw_cx - g_at_cancel.draw_cx).abs() < 1e-5 && (g_before.draw_cy - g_at_cancel.draw_cy).abs() < 1e-5);
            assert_strokes_close(modality, &s_before, &scan.modality_strokes(g_at_cancel.face_gaze_vec, 0.0, g_at_cancel.elapsed, layout.unit, false), 1e-5);

            scan.step(0.016, t0 + Duration::from_millis(16), false);
            let g_retract = scan.pill_frame_geometry(layout, &ctx).expect("first retract frame");
            assert!(scan.open() > 0.0 && scan.open() < 1.0 && (g_before.draw_cx - g_retract.draw_cx).abs() < 1e-5);
            assert_strokes_close(modality, &s_before, &scan.modality_strokes(g_retract.face_gaze_vec, 0.0, g_retract.elapsed, layout.unit, false), 1e-5);

            let mut now = t0 + Duration::from_millis(16);
            for _ in 0..200 {
                now += Duration::from_millis(16);
                scan.step(0.016, now, false);
                if !scan.is_pill_visible() { break; }
            }
            assert!(!scan.is_pill_visible() && scan.scan_elapsed == 0.0 && scan.miss_elapsed == 0.0);
        }

        let mut missed = make_scan(ScanModality::Face, ScanState::Scanning, 1.0, 0.0);
        missed.miss(t0, false);
        missed.miss_elapsed = 0.03;
        let g_miss = missed.pill_frame_geometry(layout, &ctx).expect("missed");
        assert!(g_miss.shake_x.abs() > 1.0);
        let s_miss = missed.modality_strokes(g_miss.face_gaze_vec, 0.0, g_miss.elapsed, layout.unit, false);

        missed.cancel(false);
        let g_cancel = missed.pill_frame_geometry(layout, &ctx).expect("cancelled missed");
        assert!((g_miss.draw_cx - g_cancel.draw_cx).abs() < 1e-5 && (g_miss.shake_x - g_cancel.shake_x).abs() < 1e-5);
        assert_strokes_close(ScanModality::Face, &s_miss, &missed.modality_strokes(g_cancel.face_gaze_vec, 0.0, g_cancel.elapsed, layout.unit, false), 1e-5);

        missed.step(0.016, t0 + Duration::from_millis(16), false);
        let g_decay = missed.pill_frame_geometry(layout, &ctx).expect("decaying missed");
        assert!(g_decay.shake_x.abs() > 0.0 && g_decay.shake_x.abs() < g_miss.shake_x.abs());
    }
}
