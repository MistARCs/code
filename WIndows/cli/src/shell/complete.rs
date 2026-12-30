//! Line editing for the shell: completion of commands, subcommands, options,
//! paths in the virtual file system and local paths. The history lives in
//! RAM only (it holds file names), and lines with secrets stay out of it.

use std::sync::{Arc, Mutex};

use clap::CommandFactory;
use mistarcs_core::Tree;
use mistarcs_core::vfs;
use rustyline::completion::{Completer, FilenameCompleter, Pair};
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::validate::Validator;
use rustyline::{Context, Helper};

use crate::Cli;

/// Built into the shell, not commands of the program.
const BUILT_IN: [&str; 3] = ["exit", "quit", "lock"];

/// What completion knows of the virtual file system: refreshed by the
/// shell after every command, forgotten by `lock`.
#[derive(Default)]
pub(crate) struct Snapshot {
    pub(crate) tree: Option<Tree>,
    pub(crate) cwd: String,
}

/// A command with its subcommands and long options.
struct CommandInfo {
    names: Vec<String>,
    subcommands: Vec<CommandInfo>,
    options: Vec<String>,
}

impl CommandInfo {
    fn of(cmd: &clap::Command) -> Self {
        let mut names = vec![cmd.get_name().to_string()];
        names.extend(cmd.get_visible_aliases().map(str::to_string));
        Self {
            names,
            subcommands: cmd.get_subcommands().filter(|c| !c.is_hide_set()).map(CommandInfo::of).collect(),
            options: cmd.get_arguments().filter(|a| !a.is_hide_set()).filter_map(|a| a.get_long().map(|l| format!("--{l}"))).collect(),
        }
    }

    fn find(&self, name: &str) -> Option<&CommandInfo> {
        self.subcommands.iter().find(|c| c.names.iter().any(|n| n == name))
    }
}

/// What the word under the cursor is.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Command,
    Subcommand,
    Option,
    /// a path in the virtual file system (`dirs`: directories only)
    Virtual { dirs: bool },
    Local,
    Nothing,
}

pub(crate) struct Completion {
    root: CommandInfo,
    snapshot: Arc<Mutex<Snapshot>>,
    files: FilenameCompleter,
}

impl Completion {
    pub(crate) fn new(snapshot: Arc<Mutex<Snapshot>>) -> Self {
        Self { root: CommandInfo::of(&Cli::command()), snapshot, files: FilenameCompleter::new() }
    }

    /// Decides what the current word is from the words before it.
    fn kind(&self, words: &[&str], current: &str) -> Kind {
        let Some(first) = words.first() else { return Kind::Command };
        if *first == "help" {
            return Kind::Command;
        }
        let Some(cmd) = self.root.find(first) else { return Kind::Nothing };
        if words.len() == 1 && !cmd.subcommands.is_empty() {
            return Kind::Subcommand;
        }
        if current.starts_with('-') {
            return Kind::Option;
        }
        let prev = words.last().copied().unwrap_or_default();
        if matches!(prev, "-o" | "--output" | "--manifest" | "--manifest-out") {
            return Kind::Local;
        }
        // positional arguments so far (options and their values left out)
        let positional = words[1..].iter().filter(|w| !w.starts_with('-')).count();
        match cmd.names[0].as_str() {
            "lcd" | "lls" => Kind::Local,
            "put" if positional == 0 => Kind::Local,
            "import" if positional == 0 => Kind::Local,
            "cd" | "rd" | "tree" | "md" => Kind::Virtual { dirs: true },
            "find" if positional == 0 => Kind::Nothing,
            "find" => Kind::Virtual { dirs: true },
            "put" | "import" | "ls" | "rm" | "cp" | "mv" | "attr" | "du" | "info" | "get" | "health" | "repair" | "scan" | "export" | "restore" => {
                Kind::Virtual { dirs: false }
            }
            _ => Kind::Nothing,
        }
    }

    /// Names in the virtual file system that complete `word`.
    fn virtual_paths(&self, word: &str, dirs_only: bool) -> Vec<Pair> {
        let snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tree) = &snap.tree else { return Vec::new() };
        // what was typed up to the last '/' stays as it is
        let (typed_dir, prefix) = match word.rfind('/') {
            Some(i) => (&word[..=i], &word[i + 1..]),
            None => ("", word),
        };
        let dir = vfs::resolve(&snap.cwd, if typed_dir.is_empty() { "." } else { typed_dir });
        let Ok(items) = tree.read_dir(&dir) else { return Vec::new() };
        items
            .into_iter()
            .filter(|i| i.name.starts_with(prefix) && (i.is_dir || !dirs_only))
            .map(|i| {
                let name = if i.is_dir { format!("{}/", i.name) } else { i.name.clone() };
                let replacement = format!("{typed_dir}{name}");
                // a name with a space needs quotes on the line
                let replacement = if replacement.contains(' ') { format!("\"{replacement}") } else { replacement };
                Pair { display: name, replacement }
            })
            .collect()
    }

    /// Completion of the word that ends at `pos`; returns where it starts.
    pub(crate) fn candidates(&self, line: &str, pos: usize) -> (usize, Vec<Pair>, Source) {
        let head = &line[..pos];
        let start = head.rfind(char::is_whitespace).map(|i| i + 1).unwrap_or(0);
        let current = &head[start..];
        let words: Vec<&str> = head[..start].split_whitespace().collect();
        let pick = |names: Vec<String>| names.into_iter().filter(|n| n.starts_with(current)).map(|n| Pair { display: n.clone(), replacement: n }).collect::<Vec<_>>();
        let found = match self.kind(&words, current) {
            Kind::Command => {
                let mut names: Vec<String> = self.root.subcommands.iter().flat_map(|c| c.names.clone()).collect();
                names.extend(BUILT_IN.iter().map(|s| s.to_string()));
                names.sort();
                pick(names)
            }
            Kind::Subcommand => {
                let cmd = self.root.find(words[0]).expect("checked by kind");
                pick(cmd.subcommands.iter().flat_map(|c| c.names.clone()).collect())
            }
            Kind::Option => {
                let mut cmd = self.root.find(words[0]);
                if let (Some(c), Some(sub)) = (cmd, words.get(1)) {
                    cmd = c.find(sub).or(cmd);
                }
                let mut names = cmd.map(|c| c.options.clone()).unwrap_or_default();
                names.extend(self.root.options.iter().cloned());
                pick(names)
            }
            Kind::Virtual { dirs } => self.virtual_paths(current, dirs),
            Kind::Local => return (start, Vec::new(), Source::Local),
            Kind::Nothing => Vec::new(),
        };
        (start, found, Source::Done)
    }
}

/// Who answers: `candidates` itself, or the completer for local files.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Done,
    Local,
}

impl Completer for Completion {
    type Candidate = Pair;

    fn complete(&self, line: &str, pos: usize, ctx: &Context<'_>) -> rustyline::Result<(usize, Vec<Pair>)> {
        match self.candidates(line, pos) {
            (start, found, Source::Done) => Ok((start, found)),
            (_, _, Source::Local) => self.files.complete(line, pos, ctx),
        }
    }
}

impl Hinter for Completion {
    type Hint = String;
}

impl Highlighter for Completion {}

impl Validator for Completion {}

impl Helper for Completion {}

/// Lines that may carry a secret stay out of the history.
pub(crate) fn keep_in_history(line: &str) -> bool {
    let lower = line.to_lowercase();
    !["password", "secret", "token", "codeword", "key="].iter().any(|s| lower.contains(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mistarcs_core::FileManifest;

    fn manifest(path: &str, n: u8) -> FileManifest {
        serde_json::from_value(serde_json::json!({
            "file_id": format!("00000000-0000-4000-8000-0000000000{n:02}"), "path": path, "size": 1, "hash": "",
            "k": 1, "n": 1, "segment_size": 1, "dek": "", "created_unix": 1, "segments": []
        }))
        .unwrap()
    }

    fn completion(cwd: &str) -> Completion {
        let mut tree = Tree::default();
        for (i, p) in ["/docs/report.pdf", "/docs/2026/q4.txt", "/data.bin", "/my files/a b.txt"].iter().enumerate() {
            tree.put(manifest(p, i as u8)).unwrap();
        }
        Completion::new(Arc::new(Mutex::new(Snapshot { tree: Some(tree), cwd: cwd.into() })))
    }

    fn names(c: &Completion, line: &str) -> Vec<String> {
        c.candidates(line, line.len()).1.into_iter().map(|p| p.replacement).collect()
    }

    #[test]
    fn commands_subcommands_and_options() {
        let c = completion("/");
        assert!(names(&c, "lo").contains(&"lock".to_string()), "built into the shell");
        assert!(names(&c, "pu").contains(&"put".to_string()));
        assert!(names(&c, "mk").contains(&"mkdir".to_string()), "aliases too");
        assert!(names(&c, "node ").contains(&"add".to_string()));
        assert!(names(&c, "rm --re").contains(&"--recursive".to_string()));
        assert!(names(&c, "ls --js").contains(&"--json".to_string()), "global options");
    }

    #[test]
    fn virtual_paths_relative_to_the_current_directory() {
        let c = completion("/");
        assert_eq!(names(&c, "cd d"), ["docs/"]);
        assert_eq!(names(&c, "ls docs/"), ["docs/2026/", "docs/report.pdf"]);
        assert_eq!(names(&c, "cd docs/"), ["docs/2026/"], "cd: directories only");
        assert_eq!(names(&c, "rm my"), ["\"my files/"]);
        let c = completion("/docs");
        assert_eq!(names(&c, "get re"), ["report.pdf"]);
        assert_eq!(names(&c, "ls ../d"), ["../data.bin", "../docs/"]);
    }

    #[test]
    fn local_paths_go_to_the_file_completer() {
        let c = completion("/");
        assert_eq!(c.candidates("put C:/x", 8).2, Source::Local);
        assert_eq!(c.candidates("put a.bin d", 11).2, Source::Done, "the second argument is virtual");
        assert_eq!(c.candidates("get data.bin -o ou", 18).2, Source::Local);
        assert_eq!(c.candidates("lcd D:/", 7).2, Source::Local);
    }

    #[test]
    fn secrets_stay_out_of_the_history() {
        assert!(keep_in_history("ls -l /docs"));
        assert!(!keep_in_history("node add s3 --opt secret_key=abc"));
        assert!(!keep_in_history("account add gdrive --opt refresh_token=x"));
    }
}
