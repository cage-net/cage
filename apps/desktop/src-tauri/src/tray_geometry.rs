/// Clamps the panel within the clicked monitor's work area; all coordinates are in physical pixels.
pub fn panel_position(
    anchor: (f64, f64),
    area: (f64, f64, f64, f64),
    size: (f64, f64),
    gap: f64,
) -> (i32, i32) {
    let (left, top, width, height) = area;
    let x = (anchor.0 - size.0 / 2.0).clamp(left, (left + width - size.0).max(left));
    let y = (anchor.1 - size.1 - gap).clamp(top, (top + height - size.1).max(top));
    (x.round() as i32, y.round() as i32)
}

#[cfg(test)]
mod tests {
    use super::panel_position;
    #[test]
    fn bottom_taskbar_and_right_edge() {
        assert_eq!(
            panel_position((1900., 1060.), (0., 0., 1920., 1040.), (300., 250.), 8.),
            (1620, 790)
        );
    }
    #[test]
    fn negative_monitor_with_high_dpi() {
        assert_eq!(
            panel_position((-10., 1450.), (-2560., 0., 2560., 1400.), (600., 500.), 16.),
            (-600, 900)
        );
    }
    #[test]
    fn top_taskbar_and_small_work_area() {
        assert_eq!(
            panel_position((100., 20.), (0., 48., 1920., 1032.), (300., 250.), 8.),
            (0, 48)
        );
        assert_eq!(
            panel_position((-10., 20.), (0., 0., 200., 150.), (300., 250.), 8.),
            (0, 0)
        );
    }
}
