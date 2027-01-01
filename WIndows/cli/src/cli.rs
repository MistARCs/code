//! Command line arguments: every command, subcommand and option.

use crate::*;

#[derive(Parser)]
#[command(name = "mistarcs", version = env!("MISTARCS_VERSION"), about = "Distribute files across many storage nodes. If some fail, you still get your data back.")]
pub(crate) struct Cli {
    /// MistARCs home directory (configuration and catalog)
    #[arg(long, global = true, env = "MISTARCS_HOME")]
    pub(crate) home: Option<PathBuf>,

    /// Machine readable JSON output
    #[arg(long, global = true)]
    pub(crate) json: bool,

    /// No progress output on stderr
    #[arg(long, short, global = true)]
    pub(crate) quiet: bool,

    /// Remote mode: vault and catalog come from the wandering database on the
    /// nodes (master password + second factor); nothing is stored locally
    #[arg(long, global = true)]
    pub(crate) remote: bool,

    /// Policy file to apply (testing); default: the system policy location
    #[arg(long, global = true)]
    pub(crate) policy: Option<PathBuf>,

    /// File with KEY=VALUE lines for `env:` option values (default:
    /// <home>/secrets.env, if it exists); the real environment wins
    #[arg(long, global = true, env = "MISTARCS_ENV_FILE")]
    pub(crate) env_file: Option<PathBuf>,

    /// Take over the database even if another run marks it as in use (only
    /// when no other device is writing: e.g. after a crash)
    #[arg(long, global = true)]
    pub(crate) take_over: bool,

    /// Privacy and remote mode: the encrypted node file, e.g. on a USB stick
    /// (opened with the master password and the second factor, held in RAM
    /// only; created by the first node add)
    #[arg(long, global = true, env = "MISTARCS_NODES_FILE")]
    pub(crate) nodes_file: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) cmd: Cmd,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Create the home directory, a sample configuration and the vault (asks for a password)
    Init {
        /// Create the home in a folder `home` next to the program (portable,
        /// e.g. on a USB stick); it is then used without --home
        #[arg(long)]
        portable: bool,
        /// A new computer for a database that is on your storages: asks the
        /// master password and the second factor; add your accounts, then
        /// `mistarcs db pull` brings vault and catalog back
        #[arg(long)]
        restore: bool,
    },
    /// Interactive session: run commands without restarting. The master
    /// password, the unlocked vault and the loaded plugins stay in memory
    /// until `exit` or `lock`
    Shell,
    /// Unlock the vault now (master password; remote mode: also the second
    /// factor) and load the catalog and plugins. The shell does this at its
    /// start; after `lock` it asks again
    Unlock,
    /// Version of this program: number, commit, branch and build date
    Version,
    /// Manage the vault (master password)
    #[command(subcommand)]
    Vault(VaultCmd),
    /// Wandering remote database: catalog + master key on the nodes
    #[command(subcommand)]
    Db(DbCmd),
    /// Manage storage nodes
    #[command(subcommand)]
    Node(NodeCmd),
    /// Storage accounts: an assistant signs in through the plugin and keeps
    /// the credentials in the encrypted vault (account add gdrive)
    #[command(subcommand, visible_alias = "accounts")]
    Account(AccountCmd),
    /// Sign in to a cloud service once and save its refresh token for the
    /// node options (google, onedrive, dropbox)
    Oauth {
        /// google | onedrive | dropbox
        service: String,
        /// the OAuth client id (app key) of your app registration; OneDrive:
        /// default the MistARCs app
        #[arg(long)]
        client_id: Option<String>,
        /// Write the tokens in plain text into this env file instead of the
        /// encrypted vault (default: the vault)
        #[arg(long)]
        env_file: Option<PathBuf>,
        /// prefix of the variable names (default: MISTARCS_GDRIVE, MISTARCS_ONEDRIVE, MISTARCS_DROPBOX)
        #[arg(long)]
        prefix: Option<String>,
        /// Google: full Drive access instead of only the files MistARCs creates
        #[arg(long)]
        full_access: bool,
        /// Google: sign in in a browser on this machine instead of with a device code
        #[arg(long)]
        browser: bool,
        /// only print the address, do not open a browser
        #[arg(long)]
        no_browser: bool,
        #[arg(long, hide = true)]
        auth_url: Option<String>,
        #[arg(long, hide = true)]
        token_url: Option<String>,
    },
    /// Plugins next to the binary: list them, trust a native plugin file
    #[command(subcommand)]
    Plugins(PluginsCmd),
    /// Upload a file, distributed across nodes
    Put {
        /// Local file
        file: PathBuf,
        /// Virtual path or directory (default: the file name in the current directory)
        path: Option<String>,
        /// Comma separated node names (default: [defaults].nodes or all nodes)
        #[arg(long, value_delimiter = ',')]
        nodes: Vec<String>,
        /// Fragments needed to read the file (default: half of the nodes)
        #[arg(long, short)]
        k: Option<usize>,
        /// Total fragments to create (weighted placement; may exceed the node
        /// count, so strong nodes hold several). Default: one per node.
        #[arg(long)]
        shards: Option<usize>,
        /// Replace an existing file
        #[arg(long)]
        overwrite: bool,
        /// Also write a manifest file (restore without catalog)
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Encrypt the manifest file with its own password instead of the vault
        #[arg(long, requires = "manifest_out")]
        manifest_password: bool,
        /// Do not keep the file in the catalog (only with --manifest-out)
        #[arg(long, requires = "manifest_out")]
        no_catalog: bool,
    },
    /// Download a file (from the catalog or from a manifest file)
    Get {
        /// Virtual path in the catalog (not needed with --manifest)
        #[arg(required_unless_present = "manifest")]
        path: Option<String>,
        /// Restore from a manifest file instead of the catalog
        #[arg(long, conflicts_with = "path")]
        manifest: Option<PathBuf>,
        /// Output file, "-" for stdout (default: file name in current directory)
        #[arg(long, short)]
        output: Option<String>,
        /// Heal fragments found missing or corrupt during this download
        #[arg(long, conflicts_with = "manifest")]
        repair: bool,
    },
    /// Write encrypted manifest files (fragment list + nodes + key): one file
    /// (export /a.pdf -o a.mam) or one per file (export --all [prefix] -o dir)
    Export {
        /// Virtual path; with --all: only files below this prefix
        #[arg(required_unless_present = "all")]
        path: Option<String>,
        /// Manifest file to write; with --all: the directory
        #[arg(long, short)]
        output: PathBuf,
        /// Encrypt with its own password instead of the vault (asked once)
        #[arg(long)]
        password: bool,
        /// Every file of the catalog (local or remote database), mirrored as
        /// <dir>/<path>.mam
        #[arg(long)]
        all: bool,
    },
    /// Add a file from a manifest file to the catalog
    Import {
        file: PathBuf,
        /// Virtual path (default: the path stored in the manifest)
        #[arg(long = "as")]
        target: Option<String>,
        #[arg(long)]
        overwrite: bool,
    },
    /// List a directory (default: the current one); directories end in /
    Ls {
        /// Directories or files, wildcards * and ? in the last part
        paths: Vec<String>,
        /// Long form: attribute (rw, r, i), copies, size, date
        #[arg(long, short)]
        long: bool,
        /// Also every directory below
        #[arg(short = 'R', long)]
        recursive: bool,
        /// Newest first
        #[arg(short = 't')]
        by_time: bool,
        /// Largest first
        #[arg(short = 'S')]
        by_size: bool,
    },
    /// Change the current directory (shell): cd docs, cd .., cd ../.., cd /, cd -
    Cd {
        /// Default: the root directory
        path: Option<String>,
    },
    /// Show the current directory
    Pwd,
    /// Create directories
    #[command(visible_alias = "mkdir")]
    Md {
        #[arg(required = true)]
        paths: Vec<String>,
        /// Also missing parent directories, no error if it exists
        #[arg(short, long)]
        parents: bool,
    },
    /// Remove empty directories
    #[command(visible_alias = "rmdir")]
    Rd {
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Show where every fragment of a file is stored
    Info { path: String },
    /// Move or rename files and directories (only the catalog changes);
    /// the last argument is the target, an existing directory takes them in
    Mv {
        #[arg(required = true, num_args = 2..)]
        paths: Vec<String>,
    },
    /// Copy files (a new entry on the same content: nothing is uploaded; an
    /// edit later gives the edited one new content); the last argument is the target
    Cp {
        #[arg(required = true, num_args = 2..)]
        paths: Vec<String>,
        /// Copy directories with everything in them
        #[arg(short, long)]
        recursive: bool,
    },
    /// Delete files (their fragments go when no copy uses them any more);
    /// immutable files (attribute i) always stay
    Rm {
        #[arg(required = true)]
        paths: Vec<String>,
        /// Directories with everything in them
        #[arg(short, long)]
        recursive: bool,
        /// Do not ask (also not for read-only files)
        #[arg(short, long)]
        force: bool,
        /// Delete for good, also when the trash is on
        #[arg(long)]
        purge: bool,
    },
    /// The trash (setting `trash`): with it on, `rm` moves files and
    /// directories to /.trash; `trash.days` empties it after so many days
    /// (0: only by hand)
    #[command(subcommand)]
    Trash(TrashCmd),
    /// Show or change attributes: attr +r file (read-only), attr -r file,
    /// attr +i file (immutable: no overwrite, move or delete), attr +i
    /// --until 2027-06-30 file, attr -i file (asks for the master password).
    /// Options: -R also everything below a directory
    Attr {
        /// changes (+r, -r, +i, -i, --until DATE, -R), then paths
        #[arg(required = true, allow_hyphen_values = true, trailing_var_arg = true, value_name = "CHANGES/PATHS")]
        args: Vec<String>,
    },
    /// Show a directory tree
    Tree { path: Option<String> },
    /// Sizes of directories and files
    Du { paths: Vec<String> },
    /// Find files and directories by name: find "*.pdf" [directory]
    Find {
        /// Name pattern with * and ?
        pattern: String,
        /// Where to search (default: the current directory)
        path: Option<String>,
    },
    /// Settings stored in the database: settings (show), settings immutable.password on|off,
    /// settings trash on|off, settings trash.days N (0: empty the trash only by hand),
    /// settings space.unknown last|normal|explicit, settings placement.balance on|off,
    /// settings containers.chaff PERCENT (privacy mode, 0: none)
    Settings {
        key: Option<String>,
        value: Option<String>,
    },
    /// Change the local directory (where put reads and get writes)
    Lcd { path: PathBuf },
    /// Show the local directory
    Lpwd,
    /// List the local directory; `lls *.exe` or `lls docs\\*.pdf` shows only matching names (* any run, ? one character)
    Lls { path: Option<PathBuf> },
    /// Check files for missing or broken fragments
    Health {
        /// File or directory (default: all files)
        path: Option<String>,
        /// Download and verify every fragment instead of only checking presence
        #[arg(long, conflicts_with = "quick")]
        deep: bool,
        /// Only check presence, with one listing per storage instead of one request per fragment
        #[arg(long)]
        quick: bool,
    },
    /// Scrub files oldest-first with a budget (resumable), optionally healing
    Scan {
        /// Only files below this virtual directory
        #[arg(default_value = "/")]
        prefix: String,
        /// Read and verify every fragment (default: only check presence)
        #[arg(long)]
        deep: bool,
        /// Max files to scan this run (0 = all); least-recently-scanned first
        #[arg(long, default_value_t = 20)]
        max_files: usize,
        /// Heal degraded files found during the scan
        #[arg(long)]
        repair: bool,
    },
    /// Recreate missing or broken fragments from the remaining ones
    Repair {
        /// File or directory (default: all files)
        path: Option<String>,
        /// Put fragments of a dead node onto another node: --replace dead=new
        #[arg(long, value_parser = parse_pair)]
        replace: Vec<(String, String)>,
        #[arg(long)]
        deep: bool,
    },
    /// Find objects on the storages that no file refers to any more (e.g.
    /// left on a storage that was down during rm or repair --replace) and
    /// delete them with --delete. The wandering database is never touched.
    /// Fragments of another vault on the same storages count as orphaned too.
    Orphans {
        /// Only this node (repeatable); default: every node
        #[arg(long = "node", value_name = "NAME")]
        nodes: Vec<String>,
        /// Delete what was found (asks first)
        #[arg(long)]
        delete: bool,
        /// Do not ask before deleting
        #[arg(short, long, requires = "delete")]
        force: bool,
    },
    /// Internal: lets a shell put finished background deletions into the
    /// catalog before it ends
    #[command(hide = true)]
    FinishBackground,
    /// The deletion queue: fragments of removed files that are not deleted
    /// yet, because their storage did not answer. `rm` works through it; a
    /// fragment leaves it only once its storage confirmed the deletion.
    Pending {
        /// Delete the queued fragments now (every storage not marked down,
        /// or only --node, even if it is marked down)
        #[arg(long, conflicts_with = "drop")]
        run: bool,
        /// Only this node
        #[arg(long = "node", value_name = "NAME")]
        node: Option<String>,
        /// Forget the queue of a node that is gone for good (its fragments
        /// stay where they are)
        #[arg(long, requires = "node")]
        drop: bool,
        /// Do not ask before forgetting
        #[arg(short, long, requires = "drop")]
        force: bool,
    },
    /// Containers (privacy mode): pack the live pieces of partly used
    /// containers into full ones, in a random order, and delete the old
    /// containers; suggested when it saves containers
    Defrag {
        /// Only this node
        #[arg(long = "node", value_name = "NAME")]
        node: Option<String>,
    },
    /// Move fragments from one node to another
    MoveFragments {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        /// Only files below this virtual directory
        #[arg(long, default_value = "/")]
        prefix: String,
        /// Allow two fragments of the same segment on one node (reduces fault tolerance)
        #[arg(long)]
        allow_colocate: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum VaultCmd {
    /// Change the password of the slot it opens (fragments stay valid)
    Passwd,
    /// Check the password and show vault information
    Status,
    /// Manage key slots (several passwords opening the same vault)
    #[command(subcommand)]
    Slot(SlotCmd),
}

#[derive(Subcommand)]
pub(crate) enum DbCmd {
    /// Write vault + catalog to a new random location on the [db] nodes
    Push {
        /// Remote and privacy mode: create a new, empty database (new keys)
        /// when none is found for this password and second factor
        #[arg(long)]
        new: bool,
    },
    /// Find the database (password + codeword) and show where it is; privacy
    /// mode with a stick: whether it is on the stick or on the storages
    Status,
    /// Privacy mode: create a new, empty database on the stick (--nodes-file)
    New {
        /// Where the database stays between sessions: `stick` (the only copy,
        /// a dead man's switch) or `storages` (`db store` when you finish);
        /// asked when not given
        #[arg(long, value_parser = ["stick", "storages"])]
        keep: Option<String>,
    },
    /// Privacy mode: move the database from the stick to the storages (written
    /// once, read back, then removed from the stick)
    Store,
    /// Privacy mode: move the database from the storages to the stick (written
    /// to the stick, read back, then deleted on the storages); restores the
    /// nodes it carries
    Fetch,
    /// Privacy mode: the settings the stick file keeps instead of config.toml
    /// ([db] nodes/n/k, [defaults], [proxy]): show them, set key=value
    /// (empty value removes), or take them over from config.toml
    Config {
        /// key=value, e.g. db.nodes=aws,gd,od,s3 db.n=5 db.k=3 proxy.tor=true
        values: Vec<String>,
        /// Take the settings from config.toml into the stick file
        #[arg(long, conflicts_with = "values")]
        import: bool,
    },
    /// Privacy mode: copy the stick file to another place (a second stick)
    Copy {
        /// Where the copy goes
        path: PathBuf,
    },
    /// Restore vault.json and catalog from the remote database
    Pull {
        /// Overwrite existing local vault/catalog
        #[arg(long, conflicts_with = "merge")]
        force: bool,
        /// Add entries that only exist remotely to the local catalog
        #[arg(long)]
        merge: bool,
    },
    /// Switch the second part of the database password (codeword or
    /// YubiKey): finds the database with the current one, writes it with the
    /// new one, deletes the old. Also changes the codeword (codeword -> codeword).
    Factor {
        /// codeword | yubikey
        factor: String,
        /// yubikey: use OTP slot 1 or 2 instead of the OATH entry
        #[arg(long)]
        slot: Option<u8>,
    },
    /// The YubiKey as the second factor: status, setup, test, restore
    #[command(subcommand)]
    Yubikey(YubikeyCmd),
    /// Unlock aid on this PC: `tpm` seals the second factor with the TPM, so
    /// it is not asked for here (the master password still is); `off`; `status`
    Unlock {
        /// tpm | off | status
        action: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum YubikeyCmd {
    /// Show the YubiKey and which OTP slots are in use
    Status,
    /// Create the OATH entry "MistARCs" (HMAC-SHA256, touch required) with a
    /// new secret, shown once as the backup; --slot N: an empty OTP slot instead
    Setup {
        /// use OTP slot 1 or 2 (no touch) instead of the OATH entry
        #[arg(long)]
        slot: Option<u8>,
    },
    /// Check the YubiKey and the written-down backup secret against each other
    Test {
        #[arg(long)]
        slot: Option<u8>,
    },
    /// Set up a (new) YubiKey from the backup secret
    Restore {
        #[arg(long)]
        slot: Option<u8>,
    },
    /// Diagnosis: one challenge, raw status and timing
    #[command(hide = true)]
    Probe {
        #[arg(long)]
        slot: Option<u8>,
    },
}

#[derive(Subcommand)]
pub(crate) enum SlotCmd {
    /// List key slots
    List,
    /// Add a password slot, e.g. a recovery passphrase
    Add { label: String },
    /// Remove a key slot
    Remove { label: String },
}

#[derive(Subcommand)]
pub(crate) enum PluginsCmd {
    /// Show the plugins found: official (installed with MistARCs) and your own
    List,
    /// Show what a storage plugin does and all its options (also those
    /// account add does not ask for), and the options every node may have
    /// (plugins info onedrive)
    Info { kind: String },
    /// Activate one of your own plugins (a file in your plugin folder, or a
    /// path: the file is copied there). Your own plugins are not official:
    /// you use them at your own risk.
    Activate { file: PathBuf },
    /// Deactivate one of your own plugins
    Deactivate { file: String },
    /// Build step: embed the manifest into WASM plugin files, so MistARCs
    /// knows them without compiling them at every start
    #[command(hide = true)]
    Embed { files: Vec<PathBuf> },
}

#[derive(Subcommand)]
pub(crate) enum AccountCmd {
    /// Add a storage account: asks what the plugin needs, signs in, saves the
    /// node and tests it (account add gdrive)
    Add {
        /// node kind of the plugin, e.g. gdrive, onedrive, dropbox, imap, s3, telegram
        plugin: String,
        /// node name (default: asked)
        #[arg(long)]
        name: Option<String>,
        /// options given in advance (not asked), e.g. --opt tls=starttls
        #[arg(long = "opt", value_parser = parse_pair)]
        options: Vec<(String, String)>,
        /// only print sign-in addresses, do not open a browser
        #[arg(long)]
        no_browser: bool,
        /// save without the test (write, read, delete a small object)
        #[arg(long)]
        no_test: bool,
        #[arg(long, hide = true)]
        auth_url: Option<String>,
        #[arg(long, hide = true)]
        token_url: Option<String>,
    },
    /// List the accounts (nodes), how they sign in and their stored secrets
    List,
    /// Test an account (write, read, delete a small object)
    Test { name: String },
    /// Sign in again (OAuth accounts whose access was revoked or expired)
    Reauth {
        name: String,
        #[arg(long)]
        no_browser: bool,
        #[arg(long, hide = true)]
        auth_url: Option<String>,
        #[arg(long, hide = true)]
        token_url: Option<String>,
    },
    /// Move secrets that lie in plain text (values in config.toml, or env:
    /// variables from the env file) into the encrypted vault; config.toml
    /// then refers to them, and they are removed from the env file
    Secure {
        /// Do not ask first
        #[arg(short, long)]
        force: bool,
    },
    /// Change options of an account: `account set aws size=50G jurisdiction=SE`;
    /// `option=` removes one. Secret values go into the vault. Options that say
    /// where the fragments lie (bucket, host, root …) cannot be changed: the
    /// stored fragments would not be found any more
    Set {
        name: String,
        /// option=value pairs
        #[arg(required = true, value_parser = parse_pair)]
        options: Vec<(String, String)>,
    },
    /// Remove an account: the node and its secrets in the vault
    Remove {
        name: String,
        /// Remove even if fragments are still stored there
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum TrashCmd {
    /// What lies in the trash, oldest first
    List,
    /// Put entries back where they were (or --to another place)
    Restore {
        /// trash ids (from trash list) or original paths
        #[arg(required = true)]
        entries: Vec<String>,
        /// Put a single entry here instead
        #[arg(long)]
        to: Option<String>,
    },
    /// Delete what lies in the trash for good
    Empty {
        /// Only the entries older than `trash.days`
        #[arg(long)]
        expired: bool,
        /// Do not ask
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum NodeCmd {
    /// List configured nodes with stored fragments
    List,
    /// Add or replace a node: node add NAME --kind s3 --opt bucket=x --opt region=y
    Add {
        name: String,
        #[arg(long)]
        kind: String,
        #[arg(long = "opt", value_parser = parse_pair)]
        options: Vec<(String, String)>,
    },
    /// Remove a node from the configuration
    Remove {
        name: String,
        /// Remove even if fragments are still stored there
        #[arg(long)]
        force: bool,
    },
    /// Show measured speed per node (speed chart)
    Speed,
    /// Write, read and delete a test object
    Test {
        /// Node name (default: all nodes)
        name: Option<String>,
    },
    /// Learn how many parallel connections a node profits from: test
    /// objects are stored, read and deleted with 1, 2, 4, ... connections
    /// until the throughput stops growing or the storage refuses; the result
    /// is kept in the database and used from then on (a streams or
    /// max_concurrency option you set stays the upper limit)
    Train {
        name: String,
        /// Most connections to try
        #[arg(long, default_value_t = 16)]
        max: usize,
        /// Size of a test object (like a fragment)
        #[arg(long, default_value = "1MB")]
        size: String,
        /// Forget what was learned for this node
        #[arg(long, conflicts_with_all = ["test", "set", "set_up", "set_down"])]
        reset: bool,
        /// Measure only this many connections and compare with the stored
        /// value (nothing is stored)
        #[arg(long, value_name = "N", conflicts_with = "set")]
        test: Option<usize>,
        /// Store this many connections without measuring (both directions)
        #[arg(long, value_name = "N", conflicts_with_all = ["set_up", "set_down"])]
        set: Option<usize>,
        /// Store this many connections for uploads only
        #[arg(long, value_name = "N", conflicts_with = "test")]
        set_up: Option<usize>,
        /// Store this many connections for downloads only
        #[arg(long, value_name = "N", conflicts_with = "test")]
        set_down: Option<usize>,
    },
}

pub(crate) fn parse_pair(s: &str) -> Result<(String, String), String> {
    s.split_once('=').map(|(a, b)| (a.trim().to_string(), b.trim().to_string())).ok_or_else(|| format!("expected key=value, got '{s}'"))
}
