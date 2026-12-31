use mandara_config::desktop::{LockDesign, LockFieldStyle};
use mandara_core::session_lock::{DamageList, DamageRect, SurfaceInfo};
use mandara_theme::MandaraPalette;
use tiny_skia::{Pixmap, PixmapMut};

use super::{Fonts, look};

pub(super) const MAX_OUTPUT_SCENES: usize = 8;

const BYTES_PER_PIXEL: usize = 4;

pub(super) struct Patch {
    pub rect: DamageRect,
    pub pixmap: Pixmap,
}

impl Patch {
    pub(super) fn capture(pm: &PixmapMut<'_>, rect: DamageRect) -> Option<Self> {
        let rect = rect.clamp(pm.width(), pm.height());
        if rect.is_empty() {
            return None;
        }
        let mut pixmap = Pixmap::new(rect.width, rect.height)?;
        let src_stride = pm.width() as usize * BYTES_PER_PIXEL;
        let dst_stride = rect.width as usize * BYTES_PER_PIXEL;
        let x_off = rect.x as usize * BYTES_PER_PIXEL;
        let src_data = pm.as_ref().data();
        let dst_data = pixmap.data_mut();
        for row in 0..rect.height {
            let src_off = (rect.y + row) as usize * src_stride + x_off;
            let dst_off = row as usize * dst_stride;
            dst_data[dst_off..dst_off + dst_stride]
                .copy_from_slice(&src_data[src_off..src_off + dst_stride]);
        }
        Some(Self { rect, pixmap })
    }

    pub(super) fn blit_clipped(&self, dst: &mut PixmapMut<'_>, region: DamageRect) {
        let w = dst.width();
        let h = dst.height();
        let src_rect = self.rect.clamp(w, h);
        let clip = region.clamp(w, h);
        let x0 = src_rect.x.max(clip.x);
        let y0 = src_rect.y.max(clip.y);
        let x1 = src_rect
            .x
            .saturating_add(src_rect.width)
            .min(clip.x.saturating_add(clip.width));
        let y1 = src_rect
            .y
            .saturating_add(src_rect.height)
            .min(clip.y.saturating_add(clip.height));
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let dst_stride = w as usize * BYTES_PER_PIXEL;
        let src_stride = self.pixmap.width() as usize * BYTES_PER_PIXEL;
        let copy_bytes = (x1 - x0) as usize * BYTES_PER_PIXEL;
        let src_data = self.pixmap.data();
        let dst_data = dst.data_mut();
        for y in y0..y1 {
            let dst_off = y as usize * dst_stride + x0 as usize * BYTES_PER_PIXEL;
            let src_off = (y - self.rect.y) as usize * src_stride
                + (x0 - self.rect.x) as usize * BYTES_PER_PIXEL;
            dst_data[dst_off..dst_off + copy_bytes]
                .copy_from_slice(&src_data[src_off..src_off + copy_bytes]);
        }
    }

    #[cfg(test)]
    pub(super) fn approx_bytes(&self) -> usize {
        self.pixmap.data().len()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct RestingPillKey {
    pub rect: DamageRect,
    pub design: LockDesign,
    pub field_style: LockFieldStyle,
}

pub(super) struct RestingPillPatch {
    pub key: RestingPillKey,
    pub patch: Patch,
}

pub(super) struct StaticPatches {
    pub auth_bg: Patch,
    pub avatar_bg: Option<Patch>,
    pub pill_bg: Option<Patch>,
    pub resting_pill: Option<RestingPillPatch>,
}

impl StaticPatches {
    pub(super) fn covers_all(&self, list: &DamageList) -> bool {
        list.as_slice().iter().all(|&r| {
            self.auth_bg.rect.contains(r)
                || self.avatar_bg.as_ref().is_some_and(|p| p.rect.contains(r))
                || self.pill_bg.as_ref().is_some_and(|p| p.rect.contains(r))
        })
    }

    pub(super) fn blit_all(&self, dst: &mut PixmapMut<'_>, list: &DamageList) {
        for &r in list.as_slice() {
            if self.auth_bg.rect.contains(r) {
                self.auth_bg.blit_clipped(dst, r);
            } else if let Some(avatar) = &self.avatar_bg
                && avatar.rect.contains(r)
            {
                avatar.blit_clipped(dst, r);
            } else if let Some(pill) = &self.pill_bg
                && pill.rect.contains(r)
            {
                pill.blit_clipped(dst, r);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn approx_bytes(&self) -> usize {
        self.auth_bg.approx_bytes()
            + self.avatar_bg.as_ref().map_or(0, Patch::approx_bytes)
            + self.pill_bg.as_ref().map_or(0, Patch::approx_bytes)
            + self
                .resting_pill
                .as_ref()
                .map_or(0, |rp| rp.patch.approx_bytes())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct StaticSceneMeta {
    pub width: u32,
    pub height: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub scale_bits: u32,
    pub focused: bool,
    pub blank: bool,
    pub demo: bool,
    pub rtl: bool,
    pub clock_24h: bool,
    pub lang: mandara_i18n::Lang,
    pub wallpaper_rev: u64,
    pub wallpaper_identity: Option<(usize, u32, u32)>,
    pub wallpaper_luma_bits: Option<u32>,
    pub avatar_rev: u64,
    pub avatar_identity: Option<(usize, u32, u32)>,
    pub widgets_rev: u64,
    pub battery: Option<(u8, bool)>,
}

#[derive(Clone, PartialEq)]
pub(super) struct StaticSceneKey {
    pub meta: StaticSceneMeta,
    pub palette: MandaraPalette,
    pub fonts: Fonts,
    pub look: look::LockLook,
    pub user_display: String,
    pub time_text: String,
    pub ampm: Option<String>,
    pub date_text: Option<String>,
    pub keyboard_layout: String,
}

impl StaticSceneKey {
    #[expect(clippy::too_many_arguments, reason = "borrowed static scene fields validated without allocating")]
    pub(super) fn matches(
        &self,
        meta: &StaticSceneMeta,
        palette: &MandaraPalette,
        fonts: &Fonts,
        look: &look::LockLook,
        user_display: &str,
        (time_text, ampm, date_text): (&str, Option<&str>, Option<&str>),
        keyboard_layout: &str,
    ) -> bool {
        self.meta == *meta
            && self.time_text == time_text
            && self.ampm.as_deref() == ampm
            && self.date_text.as_deref() == date_text
            && self.keyboard_layout == keyboard_layout
            && self.user_display == user_display
            && self.fonts == *fonts
            && self.palette == *palette
            && self.look == *look
    }

    pub(super) fn from_parts(
        meta: StaticSceneMeta,
        palette: &MandaraPalette,
        fonts: &Fonts,
        look: &look::LockLook,
        user_display: &str,
        (time_text, ampm, date_text): (&str, Option<&str>, Option<&str>),
        keyboard_layout: &str,
    ) -> Self {
        Self {
            meta,
            palette: palette.clone(),
            fonts: fonts.clone(),
            look: look.clone(),
            user_display: user_display.to_string(),
            time_text: time_text.to_string(),
            ampm: ampm.map(str::to_string),
            date_text: date_text.map(str::to_string),
            keyboard_layout: keyboard_layout.to_string(),
        }
    }

    #[expect(clippy::too_many_arguments, reason = "borrowed unfocused output validation without allocating")]
    pub(super) fn matches_unfocused(
        &self,
        info: &SurfaceInfo,
        demo: bool,
        rtl: bool,
        clock_24h: bool,
        lang: mandara_i18n::Lang,
        palette: &MandaraPalette,
        fonts: &Fonts,
        look: &look::LockLook,
        wallpaper_rev: u64,
        wallpaper_identity: Option<(usize, u32, u32)>,
        wallpaper_luma_bits: Option<u32>,
        widgets_rev: u64,
        (time_text, ampm, date_text): (&str, Option<&str>, Option<&str>),
    ) -> bool {
        !self.meta.focused
            && !info.focused
            && !self.meta.blank
            && self.meta.logical_width == info.width
            && self.meta.logical_height == info.height
            && self.meta.scale_bits == info.scale.to_bits()
            && self.meta.demo == demo
            && self.meta.rtl == rtl
            && self.meta.clock_24h == clock_24h
            && self.meta.lang == lang
            && self.meta.wallpaper_rev == wallpaper_rev
            && self.meta.wallpaper_identity == wallpaper_identity
            && self.meta.wallpaper_luma_bits == wallpaper_luma_bits
            && self.meta.widgets_rev == widgets_rev
            && self.time_text == time_text
            && self.ampm.as_deref() == ampm
            && self.date_text.as_deref() == date_text
            && self.fonts == *fonts
            && self.palette == *palette
            && self.look == *look
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DynamicRegions {
    pub auth: DamageRect,
    pub avatar: DamageRect,
    pub avatar_dirty: bool,
    pub pill: DamageRect,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct FramePlan {
    pub current_damage: DamageList,
    pub paint_list: DamageList,
    pub draw_auth: bool,
    pub draw_avatar: bool,
    pub draw_pill: bool,
}

impl DynamicRegions {
    pub(super) fn plan_frame(
        self,
        prev_auth: DamageRect,
        prev_avatar: DamageRect,
        prev_pill: DamageRect,
        repair: &DamageList,
        (width, height): (u32, u32),
    ) -> FramePlan {
        let auth = self.auth.clamp(width, height);
        let avatar = self.avatar.clamp(width, height);
        let pill = self.pill.clamp(width, height);
        let prev_auth = prev_auth.clamp(width, height);
        let prev_avatar = prev_avatar.clamp(width, height);
        let prev_pill = prev_pill.clamp(width, height);
        let clamped_repair = repair.clamp(width, height);

        let mut current_damage = DamageList::EMPTY;
        current_damage.push(auth.union(prev_auth).clamp(width, height));
        let avatar_changed = self.avatar_dirty || avatar != prev_avatar;
        if avatar_changed {
            current_damage.push(avatar.union(prev_avatar).clamp(width, height));
        }
        let pill_damage = pill.union(prev_pill).clamp(width, height);
        if !pill_damage.is_empty() {
            current_damage.push(pill_damage);
        }

        loop {
            let mut paint_list = current_damage;
            paint_list.extend(&clamped_repair);

            let draw_auth = !auth.is_empty() && paint_list.intersects_rect(auth);
            let draw_avatar = !avatar.is_empty() && (avatar_changed || paint_list.intersects_rect(avatar));
            let draw_pill = !pill.is_empty() && paint_list.intersects_rect(pill);

            let mut expanded = false;
            if draw_auth && !paint_list.contains_rect(auth) {
                current_damage.push(auth);
                expanded = true;
            }
            if draw_avatar && !paint_list.contains_rect(avatar) {
                current_damage.push(avatar);
                expanded = true;
            }
            if draw_pill && !paint_list.contains_rect(pill) {
                current_damage.push(pill);
                expanded = true;
            }
            if !expanded {
                return FramePlan {
                    current_damage,
                    paint_list,
                    draw_auth,
                    draw_avatar,
                    draw_pill,
                };
            }
        }
    }
}

#[derive(Copy, Clone)]
pub(super) enum SceneLayout {
    Lower(super::LowerLayout),
    Material(super::material::MaterialLayout),
    Unfocused,
}

pub(super) struct OutputSceneEntry {
    pub output: String,
    pub scene: OutputScene,
}

impl OutputSceneEntry {
    pub(super) fn matches_surface(&self, info: &SurfaceInfo) -> bool {
        self.output == info.output
    }
}

pub(super) struct OutputScene {
    pub key: StaticSceneKey,
    pub soft_alpha_bits: u32,
    pub settled: bool,
    pub layout: SceneLayout,
    pub widgets_synced: Option<(Option<i64>, u64, u64)>,
    pub patches: Option<StaticPatches>,
    pub prev_auth_rect: DamageRect,
    pub prev_avatar_rect: DamageRect,
    pub prev_avatar_pose: Option<(u32, u32)>,
    pub prev_pill_rect: DamageRect,
    pub last_used: u64,
}

impl OutputScene {
    pub(super) fn release_patches(&mut self) {
        self.patches = None;
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct ClockTextCache {
    pub stamp: i64,
    pub time_pattern: String,
    pub date_pattern: Option<String>,
    pub clock_24h: bool,
    pub custom_time: bool,
    pub show_date: bool,
    pub lang: mandara_i18n::Lang,
    pub time_text: String,
    pub ampm: Option<String>,
    pub date_text: Option<String>,
}

pub(super) fn apply_soft_tint_rect(pm: &mut PixmapMut<'_>, rect: DamageRect, alpha: f32) {
    if alpha <= 0.0 {
        return;
    }
    let w = pm.width();
    let h = pm.height();
    let r = rect.clamp(w, h);
    if r.is_empty() {
        return;
    }
    let k = ((1.0 - alpha.clamp(0.0, 1.0)) * 256.0) as u16;
    let stride = w as usize * BYTES_PER_PIXEL;
    let data = pm.data_mut();
    if r.x == 0 && r.width == w {
        let start = r.y as usize * stride;
        let end = (r.y + r.height) as usize * stride;
        for rgba in data[start..end].as_chunks_mut::<4>().0 {
            for channel in &mut rgba[..3] {
                *channel = ((u16::from(*channel) * k) >> 8) as u8;
            }
        }
        return;
    }
    let x_off = r.x as usize * BYTES_PER_PIXEL;
    let row_bytes = r.width as usize * BYTES_PER_PIXEL;
    for y in r.y..(r.y + r.height) {
        let row_start = y as usize * stride + x_off;
        for rgba in data[row_start..row_start + row_bytes].as_chunks_mut::<4>().0 {
            for channel in &mut rgba[..3] {
                *channel = ((u16::from(*channel) * k) >> 8) as u8;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_capture_and_blit_clipped_preserve_exact_pixels() {
        let mut src = Pixmap::new(32, 24).unwrap();
        for (i, px) in src.data_mut().as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let x = (i % 32) as u8;
            let y = (i / 32) as u8;
            *px = [x * 7, y * 9, (x ^ y) * 3, 255];
        }
        let rect = DamageRect::new(4, 3, 12, 10);
        let patch = Patch::capture(&src.as_mut(), rect).unwrap();
        assert_eq!(patch.rect, rect);
        assert_eq!(patch.approx_bytes(), 12 * 10 * 4);

        let mut dst = Pixmap::new(32, 24).unwrap();
        let clip = DamageRect::new(8, 5, 16, 6);
        patch.blit_clipped(&mut dst.as_mut(), clip);
        for y in 0..24u32 {
            for x in 0..32u32 {
                let inside = (8..16).contains(&x) && (5..11).contains(&y);
                let expected = if inside {
                    src.pixel(x, y).unwrap()
                } else {
                    tiny_skia::PremultipliedColorU8::TRANSPARENT
                };
                assert_eq!(dst.pixel(x, y).unwrap(), expected, "mismatch at ({x},{y})");
            }
        }
    }

    #[test]
    fn plan_frame_keeps_disjoint_auth_and_avatar_separate_and_skips_idle_avatar() {
        let auth = DamageRect::new(400, 620, 360, 80);
        let avatar = DamageRect::new(520, 420, 120, 120);
        let bounds = (1280, 800);

        let settled_avatar = DynamicRegions {
            auth,
            avatar,
            avatar_dirty: false,
            pill: DamageRect::EMPTY,
        }
        .plan_frame(auth, avatar, DamageRect::EMPTY, &DamageList::EMPTY, bounds);
        assert!(settled_avatar.draw_auth);
        assert!(!settled_avatar.draw_avatar);
        assert!(!settled_avatar.draw_pill);
        assert_eq!(settled_avatar.current_damage.as_slice(), &[auth]);
        assert_eq!(settled_avatar.paint_list.as_slice(), &[auth]);

        let spinning_avatar = DynamicRegions {
            auth,
            avatar,
            avatar_dirty: true,
            pill: DamageRect::EMPTY,
        }
        .plan_frame(auth, avatar, DamageRect::EMPTY, &DamageList::EMPTY, bounds);
        assert!(spinning_avatar.draw_auth);
        assert!(spinning_avatar.draw_avatar);
        assert!(!spinning_avatar.draw_pill);
        assert_eq!(spinning_avatar.current_damage.as_slice().len(), 2);
        assert!(spinning_avatar.current_damage.contains_rect(auth));
        assert!(spinning_avatar.current_damage.contains_rect(avatar));
        assert!(spinning_avatar.current_damage.total_area() == auth.area() + avatar.area());

        let pill = DamageRect::new(560, 16, 160, 72);
        let with_pill = DynamicRegions {
            auth,
            avatar,
            avatar_dirty: false,
            pill,
        }
        .plan_frame(auth, avatar, pill, &DamageList::EMPTY, bounds);
        assert!(with_pill.draw_auth);
        assert!(!with_pill.draw_avatar);
        assert!(with_pill.draw_pill);
        assert_eq!(with_pill.current_damage.as_slice().len(), 2);
        assert_eq!(with_pill.current_damage.total_area(), auth.area() + pill.area());
    }

    #[test]
    fn static_patches_covers_all_detects_overflow_and_blits_disjoint_regions() {
        let mut src = Pixmap::new(64, 64).unwrap();
        for (i, px) in src.data_mut().as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *px = [(i % 64) as u8, (i / 64) as u8, 200, 255];
        }
        let auth_env = DamageRect::new(4, 36, 40, 20);
        let avatar_env = DamageRect::new(20, 4, 16, 16);
        let pill_env = DamageRect::new(42, 4, 18, 12);
        let patches = StaticPatches {
            auth_bg: Patch::capture(&src.as_mut(), auth_env).unwrap(),
            avatar_bg: Some(Patch::capture(&src.as_mut(), avatar_env).unwrap()),
            pill_bg: Some(Patch::capture(&src.as_mut(), pill_env).unwrap()),
            resting_pill: None,
        };

        let mut ok_list = DamageList::EMPTY;
        ok_list.push(DamageRect::new(8, 40, 20, 12));
        ok_list.push(DamageRect::new(22, 6, 12, 12));
        ok_list.push(DamageRect::new(44, 6, 14, 8));
        assert!(patches.covers_all(&ok_list));

        let mut dst = Pixmap::new(64, 64).unwrap();
        patches.blit_all(&mut dst.as_mut(), &ok_list);
        for &r in ok_list.as_slice() {
            for y in r.y..(r.y + r.height) {
                for x in r.x..(r.x + r.width) {
                    assert_eq!(dst.pixel(x, y), src.pixel(x, y));
                }
            }
        }

        let mut overflow = ok_list;
        overflow.push(DamageRect::new(0, 0, 64, 64));
        assert!(!patches.covers_all(&overflow));
    }

    #[test]
    fn plan_frame_paint_list_matches_canonical_extend_under_five_rect_overflow() {
        let bounds = (1000, 1000);
        let auth = DamageRect::new(400, 800, 100, 50);
        let avatar = DamageRect::new(200, 100, 80, 80);
        let pill = DamageRect::new(460, 18, 80, 40);

        let mut repair = DamageList::EMPTY;
        repair.push(DamageRect::new(260, 120, 40, 40));
        repair.push(DamageRect::new(10, 10, 30, 30));
        repair.push(DamageRect::new(900, 10, 30, 30));
        repair.push(DamageRect::new(900, 900, 30, 30));
        assert_eq!(repair.as_slice().len(), 4);

        let plan = DynamicRegions {
            auth,
            avatar,
            avatar_dirty: false,
            pill,
        }
        .plan_frame(auth, avatar, DamageRect::EMPTY, &repair, bounds);

        let mut canonical = plan.current_damage;
        canonical.extend(&repair.clamp(bounds.0, bounds.1));

        assert!(plan.draw_auth);
        assert!(plan.draw_avatar);
        assert!(plan.draw_pill);
        assert!(plan.paint_list.contains_rect(auth));
        assert!(plan.paint_list.contains_rect(avatar));
        assert!(plan.paint_list.contains_rect(pill));
        assert_eq!(plan.paint_list, canonical);
    }
}
