use mandara_core::{SpringConfig, SpringValue};
use tiny_skia::{Pixmap, PixmapMut};

const POINTER_SPRING: SpringConfig = SpringConfig::new(40.0, 12.0, 1.0);
const POINTER_DEADZONE: f32 = 0.002;
const OVERSCAN_SAFETY_PX: u32 = 2;
const MAX_OVERSCAN_PX: u32 = 192;
const BYTES_PER_PIXEL: usize = 4;

pub mod depth {
    pub const BACKDROP: f32 = -1.0;
    pub const LENS_PHOTO: f32 = -1.25;
    pub const MIDGROUND: f32 = -0.35;
    pub const FOREGROUND: f32 = 0.35;
    pub const OPTICAL_RIM: f32 = 0.55;
}

pub struct ParallaxRig {
    x: SpringValue<f32>,
    y: SpringValue<f32>,
}

impl Default for ParallaxRig {
    fn default() -> Self {
        Self::new()
    }
}

impl ParallaxRig {
    pub fn new() -> Self {
        Self {
            x: SpringValue::new(0.0, POINTER_SPRING),
            y: SpringValue::new(0.0, POINTER_SPRING),
        }
    }

    pub fn set_target(&mut self, pos: Option<(f32, f32)>, strength_px: f32, reduced_motion: bool) -> bool {
        if reduced_motion || strength_px <= 0.0 {
            return self.reset_if_needed();
        }
        let (tx, ty) = match pos {
            Some((x, y)) if x.is_finite() && y.is_finite() => (x.clamp(-1.0, 1.0), y.clamp(-1.0, 1.0)),
            _ => (0.0, 0.0),
        };
        let dx = (tx - self.x.target()).abs();
        let dy = (ty - self.y.target()).abs();
        if dx < POINTER_DEADZONE && dy < POINTER_DEADZONE {
            return false;
        }
        let cx = self.x.set_target(tx);
        let cy = self.y.set_target(ty);
        cx || cy
    }

    pub fn advance(&mut self, dt: f32, strength_px: f32, reduced_motion: bool) -> bool {
        if reduced_motion || strength_px <= 0.0 {
            self.reset_if_needed();
            return false;
        }
        let mx = self.x.step(dt);
        let my = self.y.step(dt);
        mx || my
    }

    pub fn is_moving(&self) -> bool {
        self.x.is_animating() || self.y.is_animating()
    }

    pub fn position(&self) -> (f32, f32) {
        (self.x.value(), self.y.value())
    }

    pub fn offset(&self, plane_depth: f32, strength_px: f32, scale: f32, reduced_motion: bool) -> (f32, f32) {
        if reduced_motion || strength_px <= 0.0 || !scale.is_finite() || scale <= 0.0 {
            return (0.0, 0.0);
        }
        let amp = strength_px * scale * plane_depth;
        (self.x.value() * amp, self.y.value() * amp)
    }

    pub fn overscan_px(strength_px: f32, scale: f32, reduced_motion: bool) -> u32 {
        if reduced_motion || strength_px <= 0.0 || !scale.is_finite() || scale <= 0.0 {
            return 0;
        }
        let raw = (strength_px * scale).ceil().max(0.0) as u32;
        raw.saturating_add(OVERSCAN_SAFETY_PX).min(MAX_OVERSCAN_PX)
    }

    pub fn overscan_extra_bytes(width: u32, height: u32, pad: u32) -> usize {
        if pad == 0 || width == 0 || height == 0 {
            return 0;
        }
        let base = (width as usize).saturating_mul(height as usize);
        let padded = (width as usize + 2 * pad as usize).saturating_mul(height as usize + 2 * pad as usize);
        padded.saturating_sub(base).saturating_mul(BYTES_PER_PIXEL)
    }

    fn reset_if_needed(&mut self) -> bool {
        if self.x.value() == 0.0 && self.y.value() == 0.0 && !self.is_moving() {
            return false;
        }
        self.x.snap_to(0.0);
        self.y.snap_to(0.0);
        true
    }
}

fn clamped_origin(pad: u32, dx: f32, dy: f32) -> (usize, usize) {
    let limit = pad as i32;
    let ix = if dx.is_finite() { dx.round() as i32 } else { 0 }.clamp(-limit, limit);
    let iy = if dy.is_finite() { dy.round() as i32 } else { 0 }.clamp(-limit, limit);
    ((limit - ix) as usize, (limit - iy) as usize)
}

pub fn blit_overscanned(dst: &mut PixmapMut<'_>, src: &Pixmap, pad: u32, dx: f32, dy: f32) {
    let (dw, dh) = (dst.width() as usize, dst.height() as usize);
    let (sw, sh) = (src.width() as usize, src.height() as usize);
    if dw == 0 || dh == 0 || sw == 0 || sh == 0 {
        return;
    }
    if pad == 0 && dw == sw && dh == sh {
        dst.data_mut().copy_from_slice(src.data());
        return;
    }
    let pad_u = pad as usize;
    if sw < dw + 2 * pad_u || sh < dh + 2 * pad_u {
        let copy_w = dw.min(sw);
        let copy_h = dh.min(sh);
        let row_bytes = copy_w * BYTES_PER_PIXEL;
        let dst_data = dst.data_mut();
        let src_data = src.data();
        for y in 0..copy_h {
            let d_off = y * dw * BYTES_PER_PIXEL;
            let s_off = y * sw * BYTES_PER_PIXEL;
            dst_data[d_off..d_off + row_bytes].copy_from_slice(&src_data[s_off..s_off + row_bytes]);
        }
        return;
    }
    let (sx, sy) = clamped_origin(pad, dx, dy);
    let row_bytes = dw * BYTES_PER_PIXEL;
    let dst_stride = dw * BYTES_PER_PIXEL;
    let src_stride = sw * BYTES_PER_PIXEL;
    let dst_data = dst.data_mut();
    let src_data = src.data();
    for y in 0..dh {
        let d_off = y * dst_stride;
        let s_off = (y + sy) * src_stride + sx * BYTES_PER_PIXEL;
        dst_data[d_off..d_off + row_bytes].copy_from_slice(&src_data[s_off..s_off + row_bytes]);
    }
}

pub fn blit_overscanned_rect(
    dst: &mut PixmapMut<'_>,
    src: &Pixmap,
    pad: u32,
    rect: (u32, u32, u32, u32),
    dx: f32,
    dy: f32,
) {
    let (dw, dh) = (dst.width() as usize, dst.height() as usize);
    let (sw, sh) = (src.width() as usize, src.height() as usize);
    let pad_u = pad as usize;
    if dw == 0 || dh == 0 || sw < dw + 2 * pad_u || sh < dh + 2 * pad_u {
        return;
    }
    let x0 = (rect.0 as usize).min(dw);
    let y0 = (rect.1 as usize).min(dh);
    let x1 = (rect.0 as usize).saturating_add(rect.2 as usize).min(dw);
    let y1 = (rect.1 as usize).saturating_add(rect.3 as usize).min(dh);
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let (sx, sy) = clamped_origin(pad, dx, dy);
    let row_bytes = (x1 - x0) * BYTES_PER_PIXEL;
    let dst_stride = dw * BYTES_PER_PIXEL;
    let src_stride = sw * BYTES_PER_PIXEL;
    let dst_data = dst.data_mut();
    let src_data = src.data();
    for y in y0..y1 {
        let d_off = y * dst_stride + x0 * BYTES_PER_PIXEL;
        let s_off = (y + sy) * src_stride + (x0 + sx) * BYTES_PER_PIXEL;
        dst_data[d_off..d_off + row_bytes].copy_from_slice(&src_data[s_off..s_off + row_bytes]);
    }
}

#[inline]
fn blend_premul_pixel(dst: &mut [u8], src: &[u8], cov_u8: u32) {
    let inv = 255 - cov_u8;
    for i in 0..4 {
        let s = (src[i] as u32 * cov_u8 + 127) / 255;
        let d = (dst[i] as u32 * inv + 127) / 255;
        dst[i] = (s + d).min(255) as u8;
    }
}

#[expect(clippy::too_many_arguments, reason = "destination, overscanned source, circle geometry and shift")]
pub fn blit_overscanned_circle(
    dst: &mut PixmapMut<'_>,
    src: &Pixmap,
    pad: u32,
    cx: f32,
    cy: f32,
    radius: f32,
    dx: f32,
    dy: f32,
) {
    let (dw, dh) = (dst.width() as usize, dst.height() as usize);
    let (sw, sh) = (src.width() as usize, src.height() as usize);
    let pad_u = pad as usize;
    if dw == 0 || dh == 0 || radius <= 0.5 || sw < dw + 2 * pad_u || sh < dh + 2 * pad_u {
        return;
    }
    let (sx, sy) = clamped_origin(pad, dx, dy);
    let outer_r = radius + 0.5;
    let inner_r = (radius - 0.5).max(0.0);
    let outer_r2 = outer_r * outer_r;
    let inner_r2 = inner_r * inner_r;

    let y_start = (cy - outer_r).floor().max(0.0) as usize;
    let y_end = ((cy + outer_r).ceil().max(0.0) as usize).min(dh);
    let dst_stride = dw * BYTES_PER_PIXEL;
    let src_stride = sw * BYTES_PER_PIXEL;
    let dst_data = dst.data_mut();
    let src_data = src.data();

    for y in y_start..y_end {
        let py = y as f32 + 0.5 - cy;
        let py2 = py * py;
        if py2 >= outer_r2 {
            continue;
        }
        let outer_span = (outer_r2 - py2).sqrt();
        let ox0 = (cx - outer_span).floor().max(0.0) as usize;
        let ox1 = ((cx + outer_span).ceil().max(0.0) as usize).min(dw);
        if ox0 >= ox1 {
            continue;
        }

        let (ix0, ix1) = if py2 < inner_r2 {
            let inner_span = (inner_r2 - py2).sqrt();
            let left = (cx - inner_span).ceil().max(ox0 as f32) as usize;
            let right = ((cx + inner_span).floor().max(0.0) as usize).min(ox1);
            if left < right { (left, right) } else { (ox0, ox0) }
        } else {
            (ox0, ox0)
        };

        let d_row = y * dst_stride;
        let s_row = (y + sy) * src_stride;

        for x in ox0..ix0 {
            let px = x as f32 + 0.5 - cx;
            let dist = (px * px + py2).sqrt();
            let cov = (outer_r - dist).clamp(0.0, 1.0);
            if cov > 0.0 {
                let d_off = d_row + x * BYTES_PER_PIXEL;
                let s_off = s_row + (x + sx) * BYTES_PER_PIXEL;
                blend_premul_pixel(&mut dst_data[d_off..d_off + 4], &src_data[s_off..s_off + 4], (cov * 255.0).round() as u32);
            }
        }

        if ix0 < ix1 {
            let d_off = d_row + ix0 * BYTES_PER_PIXEL;
            let s_off = s_row + (ix0 + sx) * BYTES_PER_PIXEL;
            let len = (ix1 - ix0) * BYTES_PER_PIXEL;
            dst_data[d_off..d_off + len].copy_from_slice(&src_data[s_off..s_off + len]);
        }

        let right_start = ix1.max(ix0);
        for x in right_start..ox1 {
            let px = x as f32 + 0.5 - cx;
            let dist = (px * px + py2).sqrt();
            let cov = (outer_r - dist).clamp(0.0, 1.0);
            if cov > 0.0 {
                let d_off = d_row + x * BYTES_PER_PIXEL;
                let s_off = s_row + (x + sx) * BYTES_PER_PIXEL;
                blend_premul_pixel(&mut dst_data[d_off..d_off + 4], &src_data[s_off..s_off + 4], (cov * 255.0).round() as u32);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn patterned_pixmap(w: u32, h: u32) -> Pixmap {
        let mut pm = Pixmap::new(w, h).expect("non-empty test pixmap");
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                let d = pm.data_mut();
                d[idx] = (x & 0xff) as u8;
                d[idx + 1] = (y & 0xff) as u8;
                d[idx + 2] = ((x ^ y) & 0xff) as u8;
                d[idx + 3] = 255;
            }
        }
        pm
    }

    #[test]
    fn spring_settles_and_stops_animating() {
        let mut rig = ParallaxRig::new();
        assert!(!rig.is_moving());
        assert!(rig.set_target(Some((0.8, -0.6)), 14.0, false));
        assert!(rig.is_moving());

        let mut frames = 0u32;
        let dt = 1.0 / 120.0;
        while rig.advance(dt, 14.0, false) {
            frames += 1;
            assert!(frames < 600, "spring failed to settle within 5s");
        }
        assert!(!rig.is_moving());
        let (x, y) = rig.position();
        assert!((x - 0.8).abs() < 1e-3);
        assert!((y + 0.6).abs() < 1e-3);
    }

    #[test]
    fn reduced_motion_and_zero_strength_never_animate() {
        let mut rig = ParallaxRig::new();
        assert!(!rig.set_target(Some((1.0, 1.0)), 14.0, true));
        assert!(!rig.is_moving());
        assert_eq!(rig.offset(depth::BACKDROP, 14.0, 2.0, true), (0.0, 0.0));
        assert_eq!(ParallaxRig::overscan_px(14.0, 2.0, true), 0);
        assert_eq!(ParallaxRig::overscan_px(0.0, 2.0, false), 0);
    }

    #[test]
    fn deadzone_ignores_subthreshold_noise() {
        let mut rig = ParallaxRig::new();
        assert!(!rig.set_target(Some((0.0005, -0.0005)), 14.0, false));
        assert!(!rig.is_moving());
    }

    #[test]
    fn blit_overscanned_shifts_pixels_accurately_and_clamps() {
        let (w, h, pad) = (16, 12, 4);
        let src = patterned_pixmap(w + 2 * pad, h + 2 * pad);
        let mut dst = Pixmap::new(w, h).unwrap();

        blit_overscanned(&mut dst.as_mut(), &src, pad, 3.0, -2.0);
        let sx = (pad as i32 - 3) as u32;
        let sy = (pad as i32 + 2) as u32;
        assert_eq!(dst.data()[0], sx as u8);
        assert_eq!(dst.data()[1], sy as u8);

        blit_overscanned(&mut dst.as_mut(), &src, pad, 999.0, -999.0);
        assert_eq!(dst.data()[0], 0);
        assert_eq!(dst.data()[1], (2 * pad) as u8);
    }

    #[test]
    fn blit_overscanned_rect_only_touches_target_window() {
        let (w, h, pad) = (20, 16, 4);
        let src = patterned_pixmap(w + 2 * pad, h + 2 * pad);
        let mut dst = Pixmap::new(w, h).unwrap();

        blit_overscanned_rect(&mut dst.as_mut(), &src, pad, (6, 4, 8, 6), 2.0, 1.0);
        assert_eq!(&dst.data()[0..4], &[0, 0, 0, 0]);
        let off = ((4 * w + 6) * 4) as usize;
        assert_eq!(dst.data()[off], (6 + pad - 2) as u8);
        assert_eq!(dst.data()[off + 1], (4 + pad - 1) as u8);
    }

    #[test]
    fn blit_overscanned_circle_preserves_outside_and_copies_inside() {
        let (w, h, pad) = (64, 64, 4);
        let src = patterned_pixmap(w + 2 * pad, h + 2 * pad);
        let mut dst = Pixmap::new(w, h).unwrap();

        blit_overscanned_circle(&mut dst.as_mut(), &src, pad, 32.0, 32.0, 16.0, 2.0, -1.0);
        assert_eq!(&dst.data()[0..4], &[0, 0, 0, 0]);
        let center_off = ((32 * w + 32) * 4) as usize;
        assert_eq!(dst.data()[center_off], (32 + pad - 2) as u8);
        assert_eq!(dst.data()[center_off + 1], (32 + pad + 1) as u8);
        assert_eq!(dst.data()[center_off + 3], 255);
    }

    #[test]
    fn overscan_memory_budget_is_tiny() {
        let pad_1080p = ParallaxRig::overscan_px(14.0, 1.0, false);
        let extra_1080p = ParallaxRig::overscan_extra_bytes(1920, 1080, pad_1080p);
        assert!(extra_1080p < 512 * 1024, "expected < 512 KiB at 1080p, got {extra_1080p} B");

        let pad_4k = ParallaxRig::overscan_px(14.0, 2.0, false);
        let extra_4k = ParallaxRig::overscan_extra_bytes(3840, 2160, pad_4k);
        assert!(extra_4k < 2 * 1024 * 1024, "expected < 2 MiB at 4K, got {extra_4k} B");
    }

    #[test]
    #[ignore]
    fn benchmark_parallax_engine() {
        for &(label, w, h, scale) in &[("1080p @1x", 1920u32, 1080u32, 1.0f32), ("4K @2x", 3840u32, 2160u32, 2.0f32)] {
            let pad = ParallaxRig::overscan_px(14.0, scale, false);
            let extra_kib = ParallaxRig::overscan_extra_bytes(w, h, pad) as f64 / 1024.0;
            let static_bg = patterned_pixmap(w, h);
            let padded_bg = patterned_pixmap(w + 2 * pad, h + 2 * pad);
            let mut dst = Pixmap::new(w, h).unwrap();

            const ITERS: u32 = 120;

            let t0 = Instant::now();
            for _ in 0..ITERS {
                dst.data_mut().copy_from_slice(static_bg.data());
                std::hint::black_box(dst.data()[0]);
            }
            let static_ms = t0.elapsed().as_secs_f64() * 1000.0 / ITERS as f64;

            let t1 = Instant::now();
            for i in 0..ITERS {
                let shift = ((i as f32 / ITERS as f32) * 2.0 - 1.0) * 14.0 * scale;
                blit_overscanned(&mut dst.as_mut(), &padded_bg, pad, shift, -shift * 0.7);
                std::hint::black_box(dst.data()[0]);
            }
            let overscan_ms = t1.elapsed().as_secs_f64() * 1000.0 / ITERS as f64;

            let lens_r = (h as f32 * 0.30).round();
            let t2 = Instant::now();
            for i in 0..ITERS {
                let shift = ((i as f32 / ITERS as f32) * 2.0 - 1.0) * 14.0 * scale;
                blit_overscanned_circle(
                    &mut dst.as_mut(),
                    &padded_bg,
                    pad,
                    w as f32 * 0.5,
                    h as f32 * 0.42,
                    lens_r,
                    shift,
                    -shift * 0.7,
                );
                std::hint::black_box(dst.data()[((h / 2) * w + w / 2) as usize * 4]);
            }
            let circle_ms = t2.elapsed().as_secs_f64() * 1000.0 / ITERS as f64;

            let win_w = (w as f32 * 0.44) as u32;
            let t3 = Instant::now();
            for i in 0..ITERS {
                let shift = ((i as f32 / ITERS as f32) * 2.0 - 1.0) * 14.0 * scale;
                blit_overscanned_rect(&mut dst.as_mut(), &padded_bg, pad, (w - win_w, 0, win_w, h), shift, -shift * 0.7);
                std::hint::black_box(dst.data()[((h / 2) * w + w - 10) as usize * 4]);
            }
            let rect_ms = t3.elapsed().as_secs_f64() * 1000.0 / ITERS as f64;

            println!(
                "[PARALLAX-BENCH] {label}: pad={pad}px extra_ram={extra_kib:.1}KiB | static_memcpy={static_ms:.3}ms | overscan_blit={overscan_ms:.3}ms | circle_lens={circle_ms:.3}ms | split_rect={rect_ms:.3}ms"
            );
        }

        let mut rig = ParallaxRig::new();
        rig.set_target(Some((1.0, -1.0)), 14.0, false);
        let mut frames = 0u32;
        while rig.advance(1.0 / 120.0, 14.0, false) {
            frames += 1;
        }
        println!(
            "[PARALLAX-BENCH] spring_settle: {frames} frames at 120Hz ({:.2}s) -> idle (0% CPU)",
            frames as f64 / 120.0
        );
    }
}
