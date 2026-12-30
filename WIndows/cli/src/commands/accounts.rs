//! Storage accounts (sign-in assistant) and the OAuth token helper.

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx) -> Result<u8> {
    match cmd {
        Cmd::Account(AccountCmd::Add { plugin, name, options, no_browser, no_test, auth_url, token_url }) => {
            // privacy/remote mode: the secrets go inside the node (encrypted node
            // file or RAM); otherwise into secrets.vault
            let inline = ctx.inline_secrets();
            if ctx.remote && !inline {
                bail!("remote mode keeps no local secrets.vault: give --nodes-file (an encrypted node file, e.g. on a USB stick), use the shell (nodes in RAM), or `node add` with ask: or env: values");
            }
            if !inline && !ctx.vault_path().exists() {
                bail!("no vault yet: run `mistarcs init` first (the account's secrets are kept encrypted with it)");
            }
            let Some(manifest) = ctx.connectors.manifest(&plugin).cloned() else {
                bail!("{}", ctx.connectors.missing(&plugin));
            };
            if let Some(n) = &name {
                ctx.check_storage_class(n, &plugin)?;
            } else {
                ctx.check_storage_class(&plugin, &plugin)?;
            }
            // unlock first: a wrong password should not cost a whole sign-in
            let mut store = if inline { None } else { Some(ctx.secret_store()?) };
            let existing: Vec<String> = ctx.nodes()?.names().cloned().collect();
            let o = accounts::Overrides { auth_url, token_url, open_browser: !no_browser };
            if !ctx.json && !ctx.quiet {
                eprintln!("{}", accounts::DEDICATED_HINT);
                if ctx.mode == Mode::Privacy {
                    eprintln!("{}", accounts::PRIVACY_SHARED_HINT);
                }
            }
            let acc = accounts::assistant(&manifest, name, &existing, &options, &ctx.proxy(), &o).await?;
            // build it with the real values before anything is written
            let mut resolved: BTreeMap<String, String> = acc.options.iter().cloned().collect();
            for v in resolved.values_mut() {
                if let Some(key) = v.strip_prefix(accounts::PREFIX)
                    && let Some((_, val)) = acc.secrets.iter().find(|(n, _)| n == key)
                {
                    *v = val.clone();
                }
            }
            let backend = ctx.connectors.build(&plugin, &resolved, &ctx.proxy()).context("the plugin refuses these options")?;
            if !no_test {
                eprintln!("testing (write, read, delete a small object)...");
                match mistarcs_core::engine::probe(backend.as_ref()).await {
                    Ok(d) => eprintln!("ok ({} ms)", d.as_millis()),
                    Err(e) => bail!("the test failed, nothing was saved: {e:#}"),
                }
            }
            let options = match &mut store {
                Some(store) => {
                    for (k, v) in &acc.secrets {
                        store.set(k, v);
                    }
                    store.save()?;
                    acc.options.clone()
                }
                // inside the node: the values instead of vault: references
                None => resolved.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            };
            ctx.save_node(&acc.name, &plugin, &options)?;
            ctx.out(json!({ "added": acc.name, "kind": plugin, "secrets": acc.secrets.len() }), || {
                let place = if inline { "inside the node".to_string() } else { format!("encrypted in {}", ctx.secrets_path().display()) };
                format!("account '{}' saved: node in {}, {} secret(s) {place}", acc.name, ctx.nodes_place(), acc.secrets.len())
            });
            Ok(0)
        }

        Cmd::Account(AccountCmd::List) => {
            let mut rows = Vec::new();
            // count secrets only if the store can be read without asking
            let store = if ctx.secrets_path().exists() && mistarcs_backends::secrets::var(PASSWORD_ENV).is_some() && !ctx.remote {
                ctx.secret_store().ok()
            } else {
                None
            };
            let set = ctx.nodes()?;
            for name in set.names() {
                let nc = set.node(name)?;
                let refs = nc.options.values().filter(|v| v.starts_with(accounts::PREFIX)).count();
                let m = ctx.connectors.manifest(&nc.kind);
                let identity = m
                    .map(|m| {
                        m.options
                            .iter()
                            .filter(|o| o.identity && !o.advanced)
                            .filter_map(|o| nc.options.get(&o.name).map(|v| format!("{}={v}", o.name)))
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                let stored = store.as_ref().map(|s| s.count(name));
                rows.push(json!({
                    "name": name, "kind": nc.kind, "auth": accounts::auth_kind(m, &nc.options), "vault_refs": refs,
                    "stored_secrets": stored, "identity": identity, "plugin": m.is_some(),
                }));
            }
            ctx.out(json!(rows), || {
                let mut s = format!("{:<16} {:<10} {:<20} {:<8} {}", "NAME", "KIND", "SIGN-IN", "SECRETS", "ACCOUNT");
                for r in &rows {
                    let secrets = match (r["vault_refs"].as_u64().unwrap_or(0), r["stored_secrets"].as_u64()) {
                        (0, _) => "-".to_string(),
                        (n, Some(st)) if st < n => format!("{st}/{n} !"),
                        (n, _) => format!("{n} vault"),
                    };
                    let kind = if r["plugin"].as_bool() == Some(true) { r["kind"].as_str().unwrap_or("").to_string() } else { format!("{}?", r["kind"].as_str().unwrap_or("")) };
                    s.push_str(&format!(
                        "\n{:<16} {:<10} {:<20} {:<8} {}",
                        r["name"].as_str().unwrap_or(""),
                        kind,
                        r["auth"].as_str().unwrap_or(""),
                        secrets,
                        r["identity"].as_str().unwrap_or("")
                    ));
                }
                s
            });
            Ok(0)
        }

        Cmd::Account(AccountCmd::Test { name }) => {
            // only this node: another account's missing secret must not matter
            let nc = ctx.nodes()?.node(&name)?;
            ctx.check_storage_class(&name, &nc.kind)?;
            let opts = ctx.resolve_asks(&name, &nc.options)?;
            let backend = ctx.connectors.build(&nc.kind, &opts, &ctx.proxy()).with_context(|| format!("node '{name}'"))?;
            match mistarcs_core::engine::probe(backend.as_ref()).await {
                Ok(d) => {
                    ctx.out(json!({ "node": name, "ok": true, "ms": d.as_millis() }), || format!("{name}: ok ({} ms)", d.as_millis()));
                    Ok(0)
                }
                Err(e) => {
                    ctx.out(json!({ "node": name, "ok": false, "error": format!("{e:#}") }), || format!("{name}: FAIL {e:#}"));
                    Ok(2)
                }
            }
        }

        Cmd::Account(AccountCmd::Reauth { name, no_browser, auth_url, token_url }) => {
            let nc = ctx.nodes()?.node(&name)?;
            let manifest = ctx.connectors.manifest(&nc.kind).cloned().with_context(|| ctx.connectors.missing(&nc.kind))?;
            if matches!(accounts::auth_of(&manifest, &nc.options), mistarcs_plugin_host::Auth::Fields) {
                bail!("{} accounts have no sign-in to renew; remove the account and add it again", nc.kind);
            }
            // privacy/remote mode: the token lies inside the node (encrypted node file or RAM)
            if ctx.inline_secrets() {
                let secret = nc.options.get("client_secret").filter(|v| !accounts::is_reference(v)).cloned();
                let o = accounts::Overrides { auth_url, token_url, open_browser: !no_browser };
                let refresh = accounts::reauth(&manifest, &nc.options, secret.as_deref(), &ctx.proxy(), &o).await?;
                let mut opts: Vec<(String, String)> = nc.options.iter().filter(|(k, _)| *k != "refresh_token").map(|(k, v)| (k.clone(), v.clone())).collect();
                opts.push(("refresh_token".into(), refresh));
                ctx.save_node(&name, &nc.kind, &opts)?;
                ctx.out(json!({ "reauth": name }), || format!("account '{name}': new sign-in saved in {}", ctx.nodes_place()));
                return Ok(0);
            }
            if nc.options.get("refresh_token").is_some_and(|v| !v.starts_with(accounts::PREFIX)) {
                bail!("node '{name}' keeps its refresh token outside the vault ({}); renew it there or add the account again", nc.options["refresh_token"]);
            }
            let mut store = ctx.secret_store()?;
            let secret = match nc.options.get("client_secret") {
                Some(v) => match v.strip_prefix(accounts::PREFIX) {
                    Some(key) => Some(store.get(key).cloned().with_context(|| format!("{v} is missing in the vault"))?),
                    None => Some(ctx.resolve_asks(&name, &BTreeMap::from([("client_secret".to_string(), v.clone())]))?["client_secret"].clone()),
                },
                None => None,
            };
            let secret = secret.map(|s| mistarcs_backends::secrets::var(s.strip_prefix("env:").unwrap_or("\u{0}")).unwrap_or(s));
            let o = accounts::Overrides { auth_url, token_url, open_browser: !no_browser };
            let refresh = accounts::reauth(&manifest, &nc.options, secret.as_deref(), &ctx.proxy(), &o).await?;
            let key = format!("{name}/refresh_token");
            store.set(&key, &refresh);
            store.save()?;
            if nc.options.get("refresh_token").map(String::as_str) != Some(&format!("{}{key}", accounts::PREFIX)) {
                let mut opts: Vec<(String, String)> = nc.options.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                opts.retain(|(k, _)| k != "refresh_token");
                opts.push(("refresh_token".into(), format!("{}{key}", accounts::PREFIX)));
                ctx.save_node(&name, &nc.kind, &opts)?;
            }
            ctx.out(json!({ "reauth": name }), || format!("account '{name}': new sign-in saved in the vault"));
            Ok(0)
        }

        Cmd::Account(AccountCmd::Secure { force }) => {
            let found = ctx.plain_secrets();
            if found.is_empty() {
                ctx.out(json!({ "moved": 0 }), || "no secrets in plain text".into());
                return Ok(0);
            }
            if ctx.remote {
                bail!("remote mode keeps no local secrets.vault: give these secrets as ask: instead");
            }
            if !ctx.vault_path().exists() {
                bail!("no vault yet: run `mistarcs init` first (the secrets are kept encrypted with it)");
            }
            let env_file = mistarcs_backends::secrets::loaded_file();
            let describe = |p: &accounts::PlainSecret| match &p.plain {
                accounts::Plain::Config => format!("{}.{} (config.toml)", p.node, p.option),
                accounts::Plain::EnvFile(var) => format!("{}.{} (env:{var} from {})", p.node, p.option, env_file.map(|f| f.display().to_string()).unwrap_or_default()),
            };
            if !ctx.json {
                eprintln!("secrets in plain text:");
                for p in &found {
                    eprintln!("  {}", describe(p));
                }
            }
            let go = force || {
                use std::io::IsTerminal;
                ensure!(!ctx.json && std::io::stdin().is_terminal(), "move {} secrets into the vault: confirmation needed, add -f", found.len());
                accounts::confirm("Move them into the vault and remove them from config.toml and the env file?", true)?
            };
            if !go {
                ctx.out(json!({ "moved": 0 }), || "nothing changed".into());
                return Ok(0);
            }
            // vault first, then the references in config.toml, then the env file:
            // an interruption leaves a secret in two places, never in none
            let mut store = ctx.secret_store()?;
            let mut by_node: BTreeMap<String, config::NodeConfig> = BTreeMap::new();
            let mut vars = Vec::new();
            for p in &found {
                let nc = match by_node.get_mut(&p.node) {
                    Some(nc) => nc,
                    None => by_node.entry(p.node.clone()).or_insert(ctx.nodes()?.node(&p.node)?),
                };
                let Some(current) = nc.options.get(&p.option).cloned() else { continue };
                let value = match &p.plain {
                    accounts::Plain::Config => current,
                    accounts::Plain::EnvFile(var) => {
                        vars.push(var.clone());
                        mistarcs_backends::secrets::file_only(var).with_context(|| format!("{var} is no longer in the env file"))?
                    }
                };
                let key = format!("{}/{}", p.node, p.option);
                store.set(&key, &value);
                nc.options.insert(p.option.clone(), format!("{}{key}", accounts::PREFIX));
            }
            store.save()?;
            for (node, nc) in &by_node {
                let opts: Vec<(String, String)> = nc.options.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                ctx.save_node(node, &nc.kind, &opts)?;
            }
            // variables nothing refers to any more leave the env file
            let set = ctx.nodes()?;
            let still_used = |var: &str| {
                let reference = format!("env:{var}");
                set.names().any(|n| {
                    let opts = by_node.get(n).map(|nc| nc.options.clone()).or_else(|| set.node(n).ok().map(|nc| nc.options));
                    opts.is_some_and(|o| o.values().any(|v| *v == reference))
                })
            };
            vars.sort();
            vars.dedup();
            let unused: Vec<String> = vars.into_iter().filter(|v| !still_used(v)).collect();
            let removed = match (env_file, unused.is_empty()) {
                (Some(f), false) if f.exists() => mistarcs_backends::secrets::remove(f, &unused)?,
                _ => 0,
            };
            ctx.out(json!({ "moved": found.len(), "env_file_lines_removed": removed }), || {
                let mut s = format!("{} moved into {} (config.toml refers to them)", count(found.len(), "secret", "secrets"), ctx.secrets_path().display());
                if removed > 0 {
                    s.push_str(&format!("\n{} removed from {}", count(removed, "variable", "variables"), env_file.map(|f| f.display().to_string()).unwrap_or_default()));
                }
                s
            });
            Ok(0)
        }

        Cmd::Account(AccountCmd::Set { name, options }) => {
            let nc = ctx.nodes()?.node(&name)?;
            let manifest = ctx.connectors.manifest(&nc.kind).with_context(|| ctx.connectors.missing(&nc.kind))?;
            let spec = |k: &str| manifest.options.iter().find(|o| o.name == k);
            for (k, _) in &options {
                match spec(k) {
                    Some(o) if o.identity => bail!(
                        "'{k}' says where the fragments lie; changing it would lose them (add a new account and move the fragments there)"
                    ),
                    Some(_) => {}
                    None if mistarcs_plugin_host::HOST_OPTIONS.contains(&k.as_str()) => {}
                    None => {
                        let mut known: Vec<&str> = manifest.options.iter().filter(|o| !o.identity).map(|o| o.name.as_str()).collect();
                        known.extend(mistarcs_plugin_host::HOST_OPTIONS);
                        bail!("{} has no option '{k}' (can be set: {})", nc.kind, known.join(", "));
                    }
                }
            }
            // the new options: `key=` removes one
            let mut merged = nc.options.clone();
            for (k, v) in &options {
                if v.is_empty() {
                    merged.remove(k);
                } else {
                    merged.insert(k.clone(), v.clone());
                }
            }
            // secret values given in plain text go into the vault (or stay inside an encrypted node file)
            let inline = ctx.inline_secrets();
            let plain: Vec<String> = options
                .iter()
                .filter(|(k, v)| spec(k).is_some_and(|o| o.secret) && !v.is_empty() && !accounts::is_reference(v))
                .map(|(k, _)| k.clone())
                .collect();
            if !plain.is_empty() && !inline && (ctx.remote || !ctx.vault_path().exists()) {
                bail!("{} would be stored in plain text: give it as ask or env:VARIABLE", plain.join(", "));
            }
            // check the result before writing it
            let resolved = ctx.resolve_asks(&name, &merged)?;
            ctx.connectors.build(&nc.kind, &resolved, &ctx.proxy()).context("invalid node options")?;
            if !plain.is_empty() && !inline {
                let mut store = ctx.secret_store()?;
                for k in &plain {
                    let key = format!("{name}/{k}");
                    store.set(&key, &merged[k]);
                    merged.insert(k.clone(), format!("{}{key}", accounts::PREFIX));
                }
                store.save()?;
            }
            let list: Vec<(String, String)> = merged.into_iter().collect();
            ctx.save_node(&name, &nc.kind, &list)?;
            let shown = |k: &str, v: &str| {
                if v.is_empty() {
                    "removed".to_string()
                } else if spec(k).is_some_and(|o| o.secret) {
                    "(secret)".to_string()
                } else {
                    v.to_string()
                }
            };
            let changed: serde_json::Map<String, serde_json::Value> = options.iter().map(|(k, v)| (k.clone(), json!(shown(k, v)))).collect();
            ctx.out(json!({ "account": name, "changed": changed }), || {
                let what: Vec<String> = options.iter().map(|(k, v)| format!("{k} = {}", shown(k, v))).collect();
                format!("account '{name}': {}", what.join(", "))
            });
            Ok(0)
        }

        Cmd::Account(AccountCmd::Remove { name, force }) => {
            let nc = ctx.nodes()?.node(&name)?;
            let refs = nc.options.values().any(|v| v.starts_with(accounts::PREFIX));
            if !force && ctx.catalog_path().exists() {
                let engine = ctx.engine()?;
                if let Some(u) = engine.node_usage().get(&name)
                    && u.fragments > 0
                {
                    bail!(
                        "account '{name}' still stores {} fragments of {} files; move them first (move-fragments) or use --force",
                        u.fragments,
                        u.files
                    );
                }
            }
            let removed = if refs && ctx.secrets_path().exists() {
                let mut store = ctx.secret_store()?;
                let n = store.remove_node(&name);
                store.save()?;
                n
            } else {
                0
            };
            ctx.remove_node(&name)?;
            ctx.out(json!({ "removed": name, "secrets": removed }), || format!("account '{name}' removed ({removed} secret(s) deleted from the vault)"));
            Ok(0)
        }

        Cmd::Oauth { service, client_id, env_file, prefix, full_access, browser, no_browser, auth_url, token_url } => {
            let service = oauth::Service::parse(&service)?;
            // OneDrive: the client id the plugin ships (the MistARCs app)
            let shipped = |kind: &str| match ctx.connectors.manifest(kind).map(|m| &m.auth) {
                Some(mistarcs_plugin_host::Auth::OauthDevice { client_id, .. } | mistarcs_plugin_host::Auth::OauthCode { client_id, .. }) => client_id.clone(),
                _ => None,
            };
            let client_id = match (client_id, service) {
                (Some(id), _) => id,
                (None, oauth::Service::OneDrive) => shipped("onedrive").context("no client id: install the OneDrive plugin or give --client-id")?,
                (None, _) => bail!("this service needs --client-id (your own app registration)"),
            };
            let client_secret = match service {
                oauth::Service::OneDrive => None,
                _ => Some(read_secret("Client secret (app secret): ", "MISTARCS_OAUTH_CLIENT_SECRET")?),
            };
            // the vault unless an env file is asked for; unlock it before the
            // sign-in, so a wrong password does not cost a whole sign-in
            let mut store = match &env_file {
                Some(_) => None,
                None => {
                    if ctx.remote {
                        bail!("remote mode keeps no local secrets.vault: use `account add` with ask: or env: values, or --env-file");
                    }
                    if !ctx.vault_path().exists() {
                        bail!("no vault yet: run `mistarcs init` first (the tokens are kept encrypted with it), or give --env-file for plain text");
                    }
                    Some(ctx.secret_store()?)
                }
            };
            let request = oauth::Request {
                service,
                client_id: &client_id,
                client_secret,
                full_access,
                browser,
                open_browser: !no_browser,
                auth_url,
                token_url,
                prefix,
                proxy: ctx.proxy(),
            };
            let keep = match (&mut store, &env_file) {
                (Some(store), _) => oauth::Keep::Vault(store),
                (None, Some(path)) => oauth::Keep::EnvFile(path),
                (None, None) => unreachable!("one of them is set above"),
            };
            let hint = oauth::run(request, keep).await?;
            ctx.out(json!({ "env_file": env_file, "vault": store.is_some() }), || hint.clone());
            Ok(0)
        }
        _ => unreachable!("not a accounts command"),
    }
}
