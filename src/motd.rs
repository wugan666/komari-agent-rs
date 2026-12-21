//! Removes the MOTD notice older Go agents installed (the Go agent does the
//! same migration at startup).

use std::os::unix::fs::{MetadataExt, PermissionsExt};

const MOTD_PATH: &str = "/etc/motd";
const LEGACY_HOOK: &str = "/etc/update-motd.d/99-komari-agent-warning";
const LEGACY_MARKER: &str = "# Komari Agent managed MOTD warning";
const WARNING_START: &str = "[Komari] Remote control is enabled on this device";
const WARNING_END: &str =
    "Uninstall Komari Agent: https://komari-document.pages.dev/en/faq/uninstall\n";

pub fn migrate_legacy() {
    remove_legacy_hook(LEGACY_HOOK);
    if let Err(e) = remove_installed_warning(MOTD_PATH) {
        log!("[warn] could not remove legacy Komari MOTD notice: {e}");
    }
}

fn remove_legacy_hook(path: &str) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            log!("[warn] could not inspect legacy update-motd hook: {e}");
            return;
        }
    };
    if !data.starts_with(format!("{LEGACY_MARKER}\n").as_bytes()) {
        log!("[warn] legacy update-motd path is not managed by Komari; leaving it in place");
        return;
    }
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            log!("[warn] could not remove legacy update-motd hook: {e}");
        }
    }
}

fn remove_warning(content: &str) -> Result<Option<String>, String> {
    let Some(start) = content.find(WARNING_START) else {
        return Ok(None);
    };
    if content[start + WARNING_START.len()..].contains(WARNING_START) {
        return Err("refusing to modify MOTD with multiple Komari warnings".into());
    }
    let Some(rel_end) = content[start..].find(WARNING_END) else {
        return Err("refusing to modify incomplete Komari warning in MOTD".into());
    };
    let end = start + rel_end + WARNING_END.len();
    let after = content[end..].strip_prefix('\n').unwrap_or(&content[end..]);
    Ok(Some(format!("{}{after}", &content[..start])))
}

fn remove_installed_warning(path: &str) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let target = if meta.file_type().is_symlink() {
        std::fs::canonicalize(path)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned()
    } else {
        path.to_string()
    };
    let meta = std::fs::metadata(&target).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!("refusing to modify non-regular MOTD {path}"));
    }
    let original = std::fs::read_to_string(&target).map_err(|e| e.to_string())?;
    let Some(content) = remove_warning(&original)? else {
        return Ok(());
    };
    let dir = crate::files::dir_of(&target);
    let (mut file, temp) =
        crate::files::create_temp(&dir, ".komari-motd-*").map_err(|e| e.to_string())?;
    let result = (|| -> std::io::Result<()> {
        use std::io::Write;
        file.set_permissions(std::fs::Permissions::from_mode(meta.mode() & 0o777))?;
        if meta.uid() != 0 || meta.gid() != 0 {
            std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid()))?;
        }
        file.write_all(content.as_bytes())?;
        drop(file);
        std::fs::rename(&temp, &target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_notice() {
        let text = format!("hello\n{WARNING_START}\nmore\n{WARNING_END}\nbye\n");
        assert_eq!(remove_warning(&text).unwrap().unwrap(), "hello\nbye\n");
        assert_eq!(remove_warning("plain").unwrap(), None);
        assert!(remove_warning(&format!("{WARNING_START} x")).is_err());
    }
}
