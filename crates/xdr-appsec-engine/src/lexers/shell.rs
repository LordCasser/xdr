//! OS command injection and direct `execve(argv[])` argument injection analyzer.

use crate::context::RequestContext;
use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::{Finding, truncate_evidence};

const MAX_WRAPPER_DEPTH: usize = 4;

const POSIX_SHELL_LAUNCHERS: &[&str] = &["sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh"];
const CMD_LAUNCHERS: &[&str] = &["cmd", "cmd.exe"];
const POWERSHELL_LAUNCHERS: &[&str] = &["powershell", "powershell.exe", "pwsh", "pwsh.exe"];

/// Evaluates an OS command execution sink (`via_shell` or direct `execve`).
pub(crate) fn analyze(
    program: &str,
    args: &[String],
    via_shell: bool,
    req: Option<&RequestContext>,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    fuel.consume_usize(program.len().max(1))?;
    let params: &[String] = req.map(|r| r.param_values.as_slice()).unwrap_or(&[]);

    if via_shell {
        let mut full_cmd = String::from(program);
        for a in args {
            fuel.consume(1)?;
            if !full_cmd.is_empty() {
                full_cmd.push(' ');
            }
            full_cmd.push_str(a);
        }
        return analyze_shell_command(&full_cmd, params, 0, fuel);
    }

    check_direct_invocation(program, args, params, 0, fuel)
}

fn check_direct_invocation(
    program: &str,
    args: &[String],
    params: &[String],
    depth: usize,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    if depth > MAX_WRAPPER_DEPTH {
        return Ok(None);
    }
    fuel.consume(1)?;

    // 1. Direct execve: user parameter controlling the executable name/path itself.
    for p in params {
        fuel.consume(1)?;
        if p.len() >= 2 && (program == p.as_str() || program.contains(p.as_str())) {
            return Ok(Some(Finding {
                rule_id: "cmd.tainted_executable".to_string(),
                ioa_id: "IOA-APP-CMDI-003".to_string(),
                category: "command_injection".to_string(),
                high_confidence: true,
                detail: "request input controls execve executable path".to_string(),
                evidence: truncate_evidence(program, 180),
            }));
        }
    }

    let bin = basename_lower(program);

    // 2. Wrapper binaries (`env`, `busybox`, `nohup`, `timeout`, `xargs`): unwrap inner command.
    if depth < MAX_WRAPPER_DEPTH
        && let Some(finding) = unwrap_wrapper_binary(&bin, args, params, depth, fuel)?
    {
        return Ok(Some(finding));
    }

    // 3. Direct invocation of a shell launcher (`sh -ec ...`, `cmd.exe /c...`, `powershell -ec ...`).
    if is_shell_launcher(&bin) {
        for (i, arg) in args.iter().enumerate() {
            fuel.consume(1)?;
            if let Some(script) = extract_shell_launcher_script(&bin, args, i) {
                if let Some(finding) = analyze_shell_command(&script, params, depth + 1, fuel)? {
                    return Ok(Some(finding));
                }
                // Even without shell metacharacters, a request param controlling the
                // command script passed to a shell launcher is high-confidence RCE.
                for p in params {
                    fuel.consume(1)?;
                    if p.len() >= 2 && script.contains(p.as_str()) {
                        return Ok(Some(Finding {
                            rule_id: "cmd.shell_launcher_tainted".to_string(),
                            ioa_id: "IOA-APP-CMDI-001".to_string(),
                            category: "command_injection".to_string(),
                            high_confidence: true,
                            detail: format!(
                                "tainted script passed to shell launcher `{bin} {arg}`"
                            ),
                            evidence: truncate_evidence(&script, 180),
                        }));
                    }
                }
                break;
            }
        }
    }

    // 4. Direct execve `argv[]` dangerous argument injection flags.
    check_dangerous_argv(&bin, args, params, fuel)
}

fn unwrap_wrapper_binary(
    bin: &str,
    args: &[String],
    params: &[String],
    depth: usize,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    match bin {
        "env" => {
            let mut j = 0usize;
            while j < args.len() {
                fuel.consume(1)?;
                let a = args[j].as_str();
                if a == "--" {
                    j += 1;
                    break;
                }
                if a == "-S" || a == "--split-string" {
                    if let Some(split_cmd) = args.get(j + 1)
                        && let Some(finding) =
                            analyze_shell_command(split_cmd, params, depth + 1, fuel)?
                    {
                        return Ok(Some(finding));
                    }
                    j += 2;
                    continue;
                }
                if let Some(rest) = a
                    .strip_prefix("-S")
                    .or_else(|| a.strip_prefix("--split-string="))
                    && !rest.is_empty()
                {
                    if let Some(finding) = analyze_shell_command(rest, params, depth + 1, fuel)? {
                        return Ok(Some(finding));
                    }
                    j += 1;
                    continue;
                }
                if matches!(a, "-u" | "-C" | "--unset" | "--chdir") {
                    j += 2;
                    continue;
                }
                if a.starts_with('-') || a.contains('=') {
                    j += 1;
                    continue;
                }
                break;
            }
            if j < args.len() {
                return check_direct_invocation(&args[j], &args[j + 1..], params, depth + 1, fuel);
            }
        }
        "nohup" => {
            let mut j = 0usize;
            if args.get(j).map(String::as_str) == Some("--") {
                j += 1;
            }
            if j < args.len() {
                return check_direct_invocation(&args[j], &args[j + 1..], params, depth + 1, fuel);
            }
        }
        "busybox" => {
            let mut j = 0usize;
            while j < args.len() {
                fuel.consume(1)?;
                let a = args[j].as_str();
                if a == "--" {
                    j += 1;
                    break;
                }
                if a.starts_with('-') {
                    j += 1;
                    continue;
                }
                break;
            }
            if j < args.len() {
                return check_direct_invocation(&args[j], &args[j + 1..], params, depth + 1, fuel);
            }
        }
        "timeout" => {
            let mut j = 0usize;
            while j < args.len() {
                fuel.consume(1)?;
                let a = args[j].as_str();
                if a == "--" {
                    j += 1;
                    break;
                }
                if matches!(a, "-k" | "--kill-after" | "-s" | "--signal") {
                    j += 2;
                    continue;
                }
                if a.starts_with('-') {
                    j += 1;
                    continue;
                }
                break;
            }
            // Skip mandatory DURATION positional argument.
            if j < args.len() {
                j += 1;
            }
            if j < args.len() {
                return check_direct_invocation(&args[j], &args[j + 1..], params, depth + 1, fuel);
            }
        }
        "xargs" => {
            let mut j = 0usize;
            while j < args.len() {
                fuel.consume(1)?;
                let a = args[j].as_str();
                if a == "--" {
                    j += 1;
                    break;
                }
                if matches!(
                    a,
                    "-a" | "-d"
                        | "-E"
                        | "-e"
                        | "-I"
                        | "-L"
                        | "-l"
                        | "-n"
                        | "-P"
                        | "-s"
                        | "--arg-file"
                        | "--delimiter"
                        | "--eof"
                        | "--replace"
                        | "--max-lines"
                        | "--max-args"
                        | "--max-procs"
                        | "--max-chars"
                ) {
                    j += 2;
                    continue;
                }
                if a.starts_with('-') {
                    j += 1;
                    continue;
                }
                break;
            }
            if j < args.len() {
                return check_direct_invocation(&args[j], &args[j + 1..], params, depth + 1, fuel);
            }
        }
        _ => {}
    }

    Ok(None)
}

fn is_shell_launcher(bin: &str) -> bool {
    POSIX_SHELL_LAUNCHERS.contains(&bin)
        || CMD_LAUNCHERS.contains(&bin)
        || POWERSHELL_LAUNCHERS.contains(&bin)
}

fn extract_shell_launcher_script(bin: &str, args: &[String], idx: usize) -> Option<String> {
    let arg = args[idx].as_str();
    let lower = arg.to_ascii_lowercase();

    if POSIX_SHELL_LAUNCHERS.contains(&bin) {
        // Match `-c` and POSIX combined short flags containing lowercase `c` (`-lc`, `-ec`, `-xc`, `-euxc`).
        let is_posix_c = arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.len() >= 2
            && arg.as_bytes()[1..].iter().all(|b| b.is_ascii_alphabetic())
            && arg.as_bytes()[1..].contains(&b'c');
        if is_posix_c {
            return args.get(idx + 1).cloned();
        }
        return None;
    }

    if CMD_LAUNCHERS.contains(&bin) {
        if lower == "/c" || lower == "/k" {
            if idx + 1 < args.len() {
                return Some(args[idx + 1..].join(" "));
            }
            return None;
        }
        // Attached `/c...` or `/k...` prefix (e.g., `cmd.exe /cwhoami`).
        if (lower.starts_with("/c") || lower.starts_with("/k")) && arg.len() > 2 {
            let mut script = arg[2..].to_string();
            if idx + 1 < args.len() {
                script.push(' ');
                script.push_str(&args[idx + 1..].join(" "));
            }
            return Some(script);
        }
        return None;
    }

    if POWERSHELL_LAUNCHERS.contains(&bin) {
        let normalized_flag = if let Some(rest) = lower.strip_prefix('/') {
            format!("-{rest}")
        } else {
            lower
        };
        let is_ps_exec = normalized_flag == "-ec"
            || (normalized_flag.len() >= 2
                && ("-command".starts_with(&normalized_flag)
                    || "-encodedcommand".starts_with(&normalized_flag)));
        if is_ps_exec && idx + 1 < args.len() {
            return Some(args[idx + 1..].join(" "));
        }
    }

    None
}

fn analyze_shell_command(
    cmd: &str,
    params: &[String],
    depth: usize,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    if cmd.is_empty() || depth > MAX_WRAPPER_DEPTH {
        return Ok(None);
    }

    let meta_positions = scan_unquoted_shell_metachars(cmd, fuel)?;

    // Check if any tainted request parameter overlaps an unquoted shell metacharacter.
    for p in params {
        fuel.consume(2)?;
        if p.len() < 2 {
            continue;
        }
        let mut search_from = 0usize;
        while search_from < cmd.len() {
            fuel.consume(1)?;
            let Some(rel) = cmd[search_from..].find(p.as_str()) else {
                break;
            };
            let start = search_from + rel;
            let end = start + p.len();

            if meta_positions.iter().any(|&pos| pos >= start && pos < end) {
                return Ok(Some(Finding {
                    rule_id: "cmd.shell_injection".to_string(),
                    ioa_id: "IOA-APP-CMDI-001".to_string(),
                    category: "command_injection".to_string(),
                    high_confidence: true,
                    detail: "tainted parameter introduces unquoted shell metacharacter".to_string(),
                    evidence: truncate_evidence(p, 180),
                }));
            }

            // Parameter directly controls the leading command word.
            if start == 0 || cmd[..start].trim().is_empty() {
                return Ok(Some(Finding {
                    rule_id: "cmd.tainted_executable".to_string(),
                    ioa_id: "IOA-APP-CMDI-003".to_string(),
                    category: "command_injection".to_string(),
                    high_confidence: true,
                    detail: "tainted parameter controls shell command binary".to_string(),
                    evidence: truncate_evidence(p, 180),
                }));
            }

            search_from = end;
        }
    }

    // Structural dangerous shell chains (reverse shells, curl|sh, etc.) even without param capture.
    let lower = cmd.to_ascii_lowercase();
    fuel.consume_usize(lower.len().min(4096))?;

    let has_dangerous_chain = lower.contains("/dev/tcp/")
        || lower.contains("/dev/udp/")
        || lower.contains("bash -i")
        || lower.contains("sh -i")
        || lower.contains("nc -e")
        || lower.contains("ncat -e")
        || (lower.contains("mkfifo") && (lower.contains("nc ") || lower.contains("telnet ")))
        || (!meta_positions.is_empty()
            && ((lower.contains("curl ") || lower.contains("wget "))
                && (lower.contains("|sh")
                    || lower.contains("| sh")
                    || lower.contains("|bash")
                    || lower.contains("| bash")))
            || (lower.contains("base64")
                && lower.contains("-d")
                && (lower.contains("|sh")
                    || lower.contains("| sh")
                    || lower.contains("|bash")
                    || lower.contains("| bash")))
            || lower.contains("python -c")
            || lower.contains("python3 -c")
            || has_versioned_python_dash_c(&lower));

    if has_dangerous_chain {
        return Ok(Some(Finding {
            rule_id: "cmd.shell_dangerous_chain".to_string(),
            ioa_id: "IOA-APP-CMDI-002".to_string(),
            category: "command_injection".to_string(),
            high_confidence: true,
            detail: "high-risk shell execution chain or reverse-shell pattern detected".to_string(),
            evidence: truncate_evidence(cmd, 180),
        }));
    }

    // Also split command segments into whitespace tokens and run wrapper/launcher/argv checks
    // so `tar --checkpoint-action=...` / `git --upload-pack=...` inside `os.system`/`exec` are caught.
    let segments = split_shell_segments(cmd, fuel)?;
    for seg in segments {
        fuel.consume(1)?;
        // Skip leading POSIX `KEY=VALUE` environment assignments in a segment.
        let mut start_idx = 0usize;
        while start_idx < seg.len() && is_env_assignment(&seg[start_idx]) {
            start_idx += 1;
        }
        if start_idx >= seg.len() {
            continue;
        }
        let seg_prog = &seg[start_idx];
        let seg_args = &seg[start_idx + 1..];
        if let Some(finding) = check_direct_invocation(seg_prog, seg_args, params, depth + 1, fuel)?
        {
            return Ok(Some(finding));
        }
    }

    Ok(None)
}

fn has_versioned_python_dash_c(lower: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = lower[from..].find("python3.") {
        let pos = from + rel + "python3.".len();
        let rest = &lower[pos..];
        let ver_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_digit() || *b == b'.')
            .count();
        if ver_len > 0 {
            let after = rest[ver_len..].trim_start();
            if after.starts_with("-c") {
                return true;
            }
        }
        from = pos;
    }
    false
}

fn is_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Splits a shell command line into command segments separated by unquoted `;`, `|`, `&`, `\n`, `\r`,
/// and tokenizes each segment into shell words respecting single/double quotes and backslash escapes.
fn split_shell_segments(cmd: &str, fuel: &mut Fuel) -> Result<Vec<Vec<String>>, BudgetExceeded> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut cur_seg: Vec<String> = Vec::new();
    let mut cur_word = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        fuel.consume(1)?;

        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur_word.push(ch);
            }
            continue;
        }

        if ch == '\\' {
            if let Some(escaped) = chars.next() {
                fuel.consume(1)?;
                cur_word.push(escaped);
            }
            continue;
        }

        if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                cur_word.push(ch);
            }
            continue;
        }

        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            ';' | '|' | '&' | '\n' | '\r' => {
                if !cur_word.is_empty() {
                    cur_seg.push(core::mem::take(&mut cur_word));
                }
                if !cur_seg.is_empty() {
                    segments.push(core::mem::take(&mut cur_seg));
                }
            }
            c if c.is_ascii_whitespace() => {
                if !cur_word.is_empty() {
                    cur_seg.push(core::mem::take(&mut cur_word));
                }
            }
            _ => cur_word.push(ch),
        }
    }

    if !cur_word.is_empty() {
        cur_seg.push(cur_word);
    }
    if !cur_seg.is_empty() {
        segments.push(cur_seg);
    }

    Ok(segments)
}

/// Scans `cmd` byte-by-byte respecting single/double quotes and backslash escapes,
/// returning byte offsets of active shell metacharacters.
fn scan_unquoted_shell_metachars(cmd: &str, fuel: &mut Fuel) -> Result<Vec<usize>, BudgetExceeded> {
    let bytes = cmd.as_bytes();
    let len = bytes.len();
    let mut positions = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;

    while i < len {
        fuel.consume(1)?;
        let b = bytes[i];

        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }

        if b == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }

        if in_double {
            match b {
                b'"' => in_double = false,
                b'`' => positions.push(i),
                b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                    positions.push(i);
                    i += 2;
                    continue;
                }
                _ => {}
            }
            i += 1;
            continue;
        }

        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b';' | b'|' | b'&' | b'`' | b'\n' | b'\r' | b'>' | b'<' => {
                positions.push(i);
            }
            b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                positions.push(i);
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    Ok(positions)
}

fn is_python_bin(bin: &str) -> bool {
    matches!(
        bin,
        "python" | "python3" | "python2" | "python.exe" | "python3.exe"
    ) || bin.starts_with("python3.")
        || bin.starts_with("python2.")
}

fn check_dangerous_argv(
    bin: &str,
    args: &[String],
    params: &[String],
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    for (idx, arg) in args.iter().enumerate() {
        fuel.consume(1)?;
        let lower = arg.to_ascii_lowercase();
        let next_arg = args.get(idx + 1).map(String::as_str);

        let ssh_cmd_opt = matches!(bin, "ssh" | "ssh.exe" | "scp" | "scp.exe" | "sftp")
            && (lower.contains("proxycommand")
                || lower.contains("localcommand")
                || ((arg == "-o" || arg.starts_with("-o"))
                    && next_arg.is_some_and(|n| {
                        let nl = n.to_ascii_lowercase();
                        nl.contains("proxycommand") || nl.contains("localcommand")
                    })));
        let scp_prog_opt =
            matches!(bin, "scp" | "scp.exe") && (arg == "-S" || arg.starts_with("-S"));

        let matched_flag = if is_python_bin(bin) {
            arg == "-c" || arg.starts_with("-c")
        } else {
            match bin {
                "git" | "git.exe" => {
                    lower == "--upload-pack"
                        || lower.starts_with("--upload-pack=")
                        || lower == "--receive-pack"
                        || lower.starts_with("--receive-pack=")
                        || lower == "--exec"
                        || lower.starts_with("--exec=")
                        || arg == "-c"
                        || arg.starts_with("-c")
                        || lower == "--config"
                        || lower.starts_with("--config=")
                }
                "tar" | "gtar" | "bsdtar" => {
                    lower == "--checkpoint-action"
                        || lower.starts_with("--checkpoint-action=")
                        || lower == "--to-command"
                        || lower.starts_with("--to-command=")
                        || lower == "--use-compress-program"
                        || lower.starts_with("--use-compress-program=")
                        || arg == "-I"
                        || arg.starts_with("-I")
                }
                "find" => {
                    matches!(lower.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                }
                "curl" | "curl.exe" => {
                    arg == "-o"
                        || arg.starts_with("-o")
                        || lower == "--output"
                        || lower.starts_with("--output=")
                        || arg == "-K"
                        || arg.starts_with("-K")
                        || lower == "--config"
                        || lower.starts_with("--config=")
                }
                "ssh" | "ssh.exe" | "scp" | "scp.exe" | "sftp" => ssh_cmd_opt || scp_prog_opt,
                "rsync" => {
                    arg == "-e"
                        || arg.starts_with("-e")
                        || lower == "--rsh"
                        || lower.starts_with("--rsh=")
                }
                "node" | "nodejs" | "node.exe" => {
                    arg == "-e"
                        || arg.starts_with("-e")
                        || lower == "--eval"
                        || lower.starts_with("--eval=")
                        || arg == "-p"
                        || arg.starts_with("-p")
                        || lower == "--print"
                        || lower.starts_with("--print=")
                        || arg == "-r"
                        || arg.starts_with("-r")
                        || lower == "--require"
                        || lower.starts_with("--require=")
                        || lower == "--import"
                        || lower.starts_with("--import=")
                }
                "perl" | "ruby" | "php" => {
                    arg == "-c"
                        || arg.starts_with("-c")
                        || arg == "-e"
                        || arg.starts_with("-e")
                        || arg == "-r"
                        || arg.starts_with("-r")
                        || lower == "--eval"
                        || lower.starts_with("--eval=")
                }
                _ => false,
            }
        };

        if !matched_flag {
            continue;
        }

        let tainted = is_arg_tainted(arg, next_arg, params, fuel)?;
        // Tainted dangerous flags are always high-confidence blocks.
        // Untainted dangerous exec-gadget flags on `git` / `tar` / `ssh` / `scp` remain
        // low-confidence audit in compatible mode and block in enforcing mode.
        let untainted_exec_gadget = matches!(bin, "git" | "git.exe")
            && (lower.starts_with("--upload-pack") || lower.starts_with("--receive-pack"))
            || matches!(bin, "tar" | "gtar" | "bsdtar")
                && (lower.starts_with("--checkpoint-action") || lower.starts_with("--to-command"))
            || ssh_cmd_opt
            || scp_prog_opt;

        if tainted || untainted_exec_gadget {
            return Ok(Some(Finding {
                rule_id: "cmd.arg_injection".to_string(),
                ioa_id: "IOA-APP-CMDI-004".to_string(),
                category: "command_injection".to_string(),
                high_confidence: tainted,
                detail: format!("dangerous argv[] flag `{arg}` detected for `{bin}`"),
                evidence: truncate_evidence(arg, 180),
            }));
        }
    }

    Ok(None)
}

fn is_arg_tainted(
    arg: &str,
    next_arg: Option<&str>,
    params: &[String],
    fuel: &mut Fuel,
) -> Result<bool, BudgetExceeded> {
    for p in params {
        fuel.consume(1)?;
        if p.len() < 2 {
            continue;
        }
        if arg.contains(p.as_str()) {
            return Ok(true);
        }
        if let Some(next) = next_arg
            && next.contains(p.as_str())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn basename_lower(path: &str) -> String {
    let trimmed = path.trim();
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    base.to_ascii_lowercase()
}
