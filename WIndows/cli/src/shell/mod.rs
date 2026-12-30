//! The interactive shell (`mistarcs shell`): one session, many commands.

mod complete;

use crate::*;

/// What a shell session keeps between commands (in memory only).
#[derive(Default)]
pub(crate) struct Session {
    /// loaded plugins (compiled ones stay compiled), with what they depend on
    pub(crate) connectors: Option<(String, Arc<crate::connectors::LazyConnectors>)>,
    pub(crate) password: Option<Zeroizing<String>>,
    pub(crate) keys: Option<(PathBuf, Arc<Keys>)>,
    pub(crate) locator: Option<(PathBuf, DbLocator)>,
    pub(crate) asked: HashMap<String, String>,
    /// current and previous directory in the virtual file system
    pub(crate) cwd: Option<String>,
    pub(crate) prev_cwd: Option<String>,
    pub(crate) active: bool,
    /// the file system as the last command left it, for completion
    pub(crate) tree: Option<mistarcs_core::Tree>,
    /// deletions `rm` left running in the background
    pub(crate) background: Vec<Background>,
    /// background deletions that finished, not yet in the catalog (home, result)
    pub(crate) finished: Vec<(PathBuf, mistarcs_core::PurgeOutcome)>,
    /// privacy/remote mode: nodes typed into the shell (with their secrets),
    /// held in RAM only; gone with `lock` and at the end
    pub(crate) ram_nodes: Option<crate::config::NodeSet>,
}

/// A deletion running in the background while the shell takes the next
/// command; its result goes into the catalog before a later command runs.
pub(crate) struct Background {
    pub(crate) home: PathBuf,
    /// the fragments it deletes (node, locator)
    pub(crate) targets: Vec<(String, String)>,
    pub(crate) handle: tokio::task::JoinHandle<mistarcs_core::PurgeOutcome>,
}

impl Session {
    /// Takes the background deletions that finished; returns the fragments
    /// the others are still deleting for `home`.
    pub(crate) async fn collect_background(&mut self, home: &Path) -> HashSet<(String, String)> {
        let (done, running): (Vec<Background>, Vec<Background>) = std::mem::take(&mut self.background).into_iter().partition(|b| b.handle.is_finished());
        for b in done {
            if let Ok(outcome) = b.handle.await {
                self.finished.push((b.home, outcome));
            }
        }
        self.background = running;
        self.background.iter().filter(|b| b.home == home).flat_map(|b| b.targets.iter().cloned()).collect()
    }

    /// Waits for every background deletion (when the shell ends).
    pub(crate) async fn wait_for_background(&mut self) {
        let n: usize = self.background.iter().map(|b| b.targets.len()).sum();
        if n == 0 {
            return;
        }
        eprintln!("waiting for the background deletion of {n} fragments...");
        for b in std::mem::take(&mut self.background) {
            if let Ok(outcome) = b.handle.await {
                self.finished.push((b.home, outcome));
            }
        }
    }
}

impl Session {
    /// Forgets every secret.
    pub(crate) fn lock(&mut self) {
        use zeroize::Zeroize;
        self.password = None;
        self.keys = None;
        self.locator = None;
        // directory and file names are private too
        self.cwd = None;
        self.prev_cwd = None;
        self.tree = None;
        self.ram_nodes = None;
        for v in self.asked.values_mut() {
            v.zeroize();
        }
        self.asked.clear();
    }
}

/// Splits a shell line into words; "..." and '...' group (backslashes stay,
/// Windows paths have them).
pub(crate) fn split_line(line: &str) -> Result<Vec<String>> {
    let (mut words, mut cur, mut quote, mut any) = (Vec::new(), String::new(), None::<char>, false);
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    ensure!(quote.is_none(), "unclosed quote");
    if any || !cur.is_empty() {
        words.push(cur);
    }
    Ok(words)
}

/// The global options given before `shell`, repeated for every command.
pub(crate) fn shell_prefix() -> Vec<std::ffi::OsString> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let with_value = ["--home", "--policy", "--env-file"];
    let mut i = 1;
    while i < args.len() {
        let a = args[i].to_string_lossy();
        if a == "shell" {
            return args[..i].to_vec();
        }
        if with_value.contains(&a.as_ref()) {
            i += 1;
        }
        i += 1;
    }
    args
}

/// Reads the shell's lines: with editing, completion and history on a
/// terminal, plain lines otherwise (scripts, redirected input).
enum LineReader {
    Editor(Box<rustyline::Editor<complete::Completion, rustyline::history::DefaultHistory>>),
    Plain,
}

impl LineReader {
    fn new(snapshot: Arc<std::sync::Mutex<complete::Snapshot>>) -> Self {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return LineReader::Plain;
        }
        let config = rustyline::Config::builder().auto_add_history(false).max_history_size(1000).map(|b| b.completion_type(rustyline::CompletionType::List).build());
        match config.and_then(rustyline::Editor::with_config) {
            Ok(mut ed) => {
                ed.set_helper(Some(complete::Completion::new(snapshot)));
                LineReader::Editor(Box::new(ed))
            }
            Err(_) => LineReader::Plain,
        }
    }

    /// The next line, or `None` at the end (Ctrl-D, end of input).
    fn read(&mut self, prompt: &str) -> Option<String> {
        use std::io::Write;
        match self {
            LineReader::Editor(ed) => loop {
                match ed.readline(prompt) {
                    Ok(line) => {
                        if !line.trim().is_empty() && complete::keep_in_history(&line) {
                            let _ = ed.add_history_entry(line.as_str());
                        }
                        // the command may ask questions: normal line input for them
                        crate::accounts::cooked_console();
                        return Some(line);
                    }
                    // Ctrl-C: drop the line, ask again
                    Err(rustyline::error::ReadlineError::Interrupted) => continue,
                    Err(_) => return None,
                }
            },
            LineReader::Plain => {
                print!("{prompt}");
                std::io::stdout().flush().ok();
                let mut line = String::new();
                match std::io::stdin().read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        println!();
                        None
                    }
                    Ok(_) => Some(line),
                }
            }
        }
    }
}

/// Unlocks the vault before the first prompt, so the first command answers
/// as fast as the others. Up to three tries for the password; without a
/// vault (or after three wrong passwords) the shell starts locked and
/// `unlock` asks again.
async fn unlock_at_start(prefix: &[std::ffi::OsString], session: &mut Session, json: bool) {
    let mut args = prefix.to_vec();
    args.push("unlock".into());
    for attempt in 1..=3 {
        // the global options given before `shell`, with `unlock`
        let Ok(cli) = Cli::try_parse_from(&args) else { return };
        match run(cli, session).await {
            Ok(_) => return,
            Err(e) => {
                let wrong = format!("{e:#}").contains("wrong password");
                let _ = error_code(json, Err(e));
                if !wrong {
                    break;
                }
                if attempt == 3 {
                    eprintln!("three wrong passwords: the shell starts locked (unlock asks again)");
                }
            }
        }
    }
}

/// `mistarcs shell`: one command per line, same syntax as on the command
/// line without `mistarcs`; built in: exit, lock, help.
pub(crate) async fn shell(json: bool, home: Option<PathBuf>) -> u8 {
    use clap::CommandFactory;
    let prefix = shell_prefix();
    let mut session = Session { active: true, ..Session::default() };
    eprintln!("MistARCs {}", env!("MISTARCS_VERSION"));
    eprintln!("MistARCs shell: commands as on the command line, without 'mistarcs'. help, lock (forget password and keys), unlock, exit.");
    let (home, source) = crate::config::resolve_home(home);
    eprintln!("home: {} ({})", home.display(), source.describe());
    unlock_at_start(&prefix, &mut session, json).await;
    let snapshot = Arc::new(std::sync::Mutex::new(complete::Snapshot::default()));
    let mut reader = LineReader::new(snapshot.clone());
    let mut last = 0u8;
    loop {
        // what completion sees: the tree and directory the last command left
        {
            let mut snap = snapshot.lock().unwrap_or_else(|e| e.into_inner());
            snap.tree = session.tree.clone();
            snap.cwd = session.cwd.clone().unwrap_or_else(|| "/".into());
        }
        let prompt = format!("mistarcs:{}> ", session.cwd.as_deref().unwrap_or("/"));
        let Some(line) = reader.read(&prompt) else { break };
        let words = match split_line(line.trim()) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("error: {e:#}");
                continue;
            }
        };
        match words.first().map(String::as_str) {
            None => continue,
            Some("exit" | "quit") => break,
            Some("lock") => {
                session.lock();
                eprintln!("password, keys and asked secrets forgotten");
                continue;
            }
            Some("help") if words.len() == 1 => {
                let _ = Cli::command().print_help();
                eprintln!("\nshell: exit, lock (forget password and keys), unlock, help <command>; Tab completes, arrow keys go through the history (kept in memory only)");
                continue;
            }
            Some("help") => {}
            Some("shell") => {
                eprintln!("already in a shell");
                continue;
            }
            _ => {}
        }
        let mut args = prefix.clone();
        args.extend(words.into_iter().map(std::ffi::OsString::from));
        let cli = match Cli::try_parse_from(args) {
            Ok(c) => c,
            Err(e) => {
                let _ = e.print();
                continue;
            }
        };
        let command_json = cli.json || json;
        last = error_code(command_json, run(cli, &mut session).await);
        if last != 0 && !command_json {
            eprintln!("(exit {last})");
        }
    }
    // finish what still deletes in the background and put it into the
    // catalog (needs the vault unlocked; otherwise it stays queued)
    session.wait_for_background().await;
    if !session.finished.is_empty() {
        let mut args = prefix.clone();
        args.push("finish-background".into());
        if let Ok(cli) = Cli::try_parse_from(args) {
            let _ = error_code(json, run(cli, &mut session).await);
        }
        if !session.finished.is_empty() {
            eprintln!("the shell is locked: the background deletions stay in the deletion queue and are tried again later");
        }
    }
    session.lock();
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_words() {
        assert_eq!(split_line(r#"put "C:\My Files\a b.txt" /x -k 2"#).unwrap(), vec!["put", r"C:\My Files\a b.txt", "/x", "-k", "2"]);
        assert_eq!(split_line("  ls   -l ").unwrap(), vec!["ls", "-l"]);
        assert_eq!(split_line("node add n --opt 'a=b c' \"\"").unwrap(), vec!["node", "add", "n", "--opt", "a=b c", ""]);
        assert!(split_line("put \"open").is_err());
        assert!(split_line("").unwrap().is_empty());
    }
}
