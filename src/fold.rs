//! Text as a search compares it.

use unicode_normalization::UnicodeNormalization as _;

/// Lower case and without the accents of Latin letters, so `jurgen gross`
/// finds Jürgen Groß.
pub fn fold(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let mut folded = String::with_capacity(text.len());
    // `nfd` splits an accented letter into the letter and its marks.
    for c in text.nfd().flat_map(char::to_lowercase) {
        match c {
            '\u{300}'..='\u{36f}' => {}
            // Letters that Unicode does not split.
            'đ' => folded.push('d'),
            'ı' => folded.push('i'),
            'ł' => folded.push('l'),
            'ø' => folded.push('o'),
            'ß' => folded.push_str("ss"),
            'æ' => folded.push_str("ae"),
            'œ' => folded.push_str("oe"),
            _ => folded.push(c),
        }
    }
    folded
}

#[cfg(test)]
mod tests {
    use super::fold;

    #[test]
    fn case_and_accents_do_not_matter() {
        for (text, folded) in [
            ("Jürgen GROß", "jurgen gross"),
            ("Ju\u{308}rgen", "jurgen"),
            ("Tomás Łukasz Šárka", "tomas lukasz sarka"),
            ("Nguyễn Văn Trần", "nguyen van tran"),
            ("Nguye\u{302}\u{303}n", "nguyen"),
            ("Ľubomír İpek Øre Ærø", "lubomir ipek ore aero"),
            ("ASCII 1-2", "ascii 1-2"),
            ("東京 Москва", "東京 москва"),
        ] {
            assert_eq!(fold(text), folded);
        }
    }
}
