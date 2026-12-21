#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

// All four boundaries must occur once, in order. Never consume a neighboring
// section because someone removed or duplicated a comment in the README.
const MARKERS: [(&str, &str); 2] = [
    ("<!-- wirezap:downloads -->", "<!-- /wirezap:downloads -->"),
    (
        "<!-- wirezap:instructions -->",
        "<!-- /wirezap:instructions -->",
    ),
];

fn render(
    readme: &str,
    [tag, source, msi, deb, archive]: [&str; 5],
) -> Result<String, &'static str> {
    let version = tag.strip_prefix("wirezap-v").ok_or("wrong release tag")?;
    if version.split('.').count() != 3
        || !version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("expected a three-part WireZap version");
    }
    let hex = |s: &str, len| s.len() == len && s.bytes().all(|c| c.is_ascii_hexdigit());
    if !hex(source, 40) || ![msi, deb, archive].iter().all(|hash| hex(hash, 64)) {
        return Err("invalid source commit or package SHA-256");
    }

    let mut rest = readme;
    let mut output = String::with_capacity(readme.len());
    let blocks = [
        format!(
            include_str!("../downloads.md.in"),
            version = version,
            msi = msi,
            deb = deb,
            archive = archive
        ),
        format!(
            include_str!("../instructions.md.in"),
            version = version,
            source = source,
            msi = msi,
            deb = deb,
            archive = archive
        ),
    ];
    for ((start, end), block) in MARKERS.into_iter().zip(blocks) {
        if readme.matches(start).count() != 1 || readme.matches(end).count() != 1 {
            return Err("missing or duplicate README marker");
        }
        let (before, tail) = rest.split_once(start).ok_or("misplaced section start")?;
        let (_, after) = tail.split_once(end).ok_or("misplaced section end")?;
        output.push_str(before);
        output.push_str(&format!("{start}\n\n{}\n\n{end}", block.trim_end()));
        rest = after;
    }
    output.push_str(rest);
    Ok(output)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [tag, source, msi, deb, archive] = args.as_slice() else {
        return Err("usage: wirezap-release-readme TAG COMMIT MSI_SHA256 DEB_SHA256 ARCHIVE_SHA256 < README.md".into());
    };
    let mut readme = String::new();
    io::stdin().read_to_string(&mut readme)?;
    let rendered = render(&readme, [tag, source, msi, deb, archive])?;
    io::stdout().write_all(rendered.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests;
