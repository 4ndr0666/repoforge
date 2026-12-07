use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("teardown left residual sandbox directory: {0}")]
    ResidualDirectory(PathBuf),
    #[error("command timed out after {0}s")]
    CommandTimeout(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunJournal {
    pub run_id: String,
    pub manifest_id: String,
    pub sandbox_root: PathBuf,
    pub pids: Vec<u32>,
    pub container_ids: Vec<String>,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct SandboxPaths {
    pub root: PathBuf,
    pub home: PathBuf,
    pub xdg_config: PathBuf,
    pub xdg_data: PathBuf,
    pub xdg_cache: PathBuf,
    pub tmp_dir: PathBuf,
    pub work_dir: PathBuf,
}

pub struct SandboxRun {
    pub run_id: String,
    pub manifest_id: String,
    pub paths: SandboxPaths,
    journal_path: PathBuf,
    journal: RunJournal,
    torn_down: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct GcReport {
    pub journals_swept: usize,
    pub pids_terminated: usize,
    pub dirs_removed: usize,
}

impl SandboxRun {
    /// Sweep crashed/orphaned runs from prior killed executions before creating a new sandbox.
    pub fn gc_orphans(state_dir: &Path) -> Result<GcReport, SandboxError> {
        let journals_dir = state_dir.join("journals");
        let mut report = GcReport::default();
        if !journals_dir.exists() {
            return Ok(report);
        }

        for entry in fs::read_dir(&journals_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path)?;
            if let Ok(journal) = serde_json::from_str::<RunJournal>(&raw) {
                for pid in read_terminal_pids(&journal.sandbox_root) {
                    if terminate_pid(pid) {
                        report.pids_terminated += 1;
                    }
                }
                for pid in &journal.pids {
                    if terminate_pid(*pid) {
                        report.pids_terminated += 1;
                    }
                }
                if journal.sandbox_root.exists() {
                    remove_dir_all_force(&journal.sandbox_root)?;
                    report.dirs_removed += 1;
                }
            }
            fs::remove_file(&path)?;
            report.journals_swept += 1;
        }
        Ok(report)
    }

    pub fn create(state_dir: &Path, manifest_id: &str) -> Result<Self, SandboxError> {
        let run_id = Uuid::new_v4().to_string();
        fs::create_dir_all(state_dir)?;
        let abs_state = fs::canonicalize(state_dir)?;
        let journals_dir = abs_state.join("journals");
        let runs_dir = abs_state.join("runs");
        fs::create_dir_all(&journals_dir)?;
        fs::create_dir_all(&runs_dir)?;

        let root = runs_dir.join(&run_id);
        let paths = SandboxPaths {
            home: root.join("home"),
            xdg_config: root.join("xdg_config"),
            xdg_data: root.join("xdg_data"),
            xdg_cache: root.join("xdg_cache"),
            tmp_dir: root.join("tmp"),
            work_dir: root.join("work"),
            root,
        };
        for dir in [
            &paths.root,
            &paths.home,
            &paths.xdg_config,
            &paths.xdg_data,
            &paths.xdg_cache,
            &paths.tmp_dir,
            &paths.work_dir,
        ] {
            fs::create_dir_all(dir)?;
        }

        let journal = RunJournal {
            run_id: run_id.clone(),
            manifest_id: manifest_id.to_string(),
            sandbox_root: paths.root.clone(),
            pids: Vec::new(),
            container_ids: Vec::new(),
            started_at: Utc::now(),
        };
        let journal_path = journals_dir.join(format!("{run_id}.json"));
        persist_journal(&journal_path, &journal)?;

        Ok(Self {
            run_id,
            manifest_id: manifest_id.to_string(),
            paths,
            journal_path,
            journal,
            torn_down: false,
        })
    }

    /// Build a strictly isolated Command using `env_clear()` + isolated HOME/XDG_*/TMPDIR.
    pub fn build_command(
        &self,
        program: &str,
        args: &[String],
        extra_env: &BTreeMap<String, String>,
    ) -> Command {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(&self.paths.work_dir)
            .env_clear()
            .env("HOME", &self.paths.home)
            .env("USERPROFILE", &self.paths.home)
            .env("XDG_CONFIG_HOME", &self.paths.xdg_config)
            .env("XDG_DATA_HOME", &self.paths.xdg_data)
            .env("XDG_CACHE_HOME", &self.paths.xdg_cache)
            .env("TMPDIR", &self.paths.tmp_dir)
            .env("TEMP", &self.paths.tmp_dir)
            .env("TMP", &self.paths.tmp_dir);

        if let Ok(path_val) = std::env::var("PATH") {
            cmd.env("PATH", path_val);
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        cmd
    }

    pub fn spawn_tracked(
        &mut self,
        program: &str,
        args: &[String],
        extra_env: &BTreeMap<String, String>,
    ) -> Result<Child, SandboxError> {
        let mut cmd = self.build_command(program, args, extra_env);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = cmd.spawn()?;
        self.track_pid(child.id())?;
        Ok(child)
    }

    /// Record an externally spawned PID (e.g., native desktop terminal emulator) in the
    /// write-ahead journal so teardown and orphan GC always terminate it.
    pub fn track_pid(&mut self, pid: u32) -> Result<(), SandboxError> {
        if !self.journal.pids.contains(&pid) {
            self.journal.pids.push(pid);
            persist_journal(&self.journal_path, &self.journal)?;
        }
        Ok(())
    }

    pub fn run_command(
        &mut self,
        program: &str,
        args: &[String],
        extra_env: &BTreeMap<String, String>,
    ) -> Result<Output, SandboxError> {
        let child = self.spawn_tracked(program, args, extra_env)?;
        let out = child.wait_with_output()?;
        Ok(out)
    }

    /// Async-safe command runner with a default 180s timeout so hung child processes never
    /// starve Tokio worker threads or lock the UI session mutex indefinitely.
    pub async fn run_command_async(
        &mut self,
        program: &str,
        args: &[String],
        extra_env: &BTreeMap<String, String>,
    ) -> Result<Output, SandboxError> {
        self.run_command_async_timeout(
            program,
            args,
            extra_env,
            std::time::Duration::from_secs(180),
        )
        .await
    }

    /// Async-safe command runner with an explicit timeout; kills the entire tracked process group
    /// if the deadline expires.
    pub async fn run_command_async_timeout(
        &mut self,
        program: &str,
        args: &[String],
        extra_env: &BTreeMap<String, String>,
        timeout: std::time::Duration,
    ) -> Result<Output, SandboxError> {
        let child = self.spawn_tracked(program, args, extra_env)?;
        let pid = child.id();
        let handle = tokio::task::spawn_blocking(move || child.wait_with_output());
        match tokio::time::timeout(timeout, handle).await {
            Ok(join_res) => join_res
                .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))?
                .map_err(SandboxError::Io),
            Err(_) => {
                let _ = terminate_pid(pid);
                Err(SandboxError::CommandTimeout(timeout.as_secs()))
            }
        }
    }

    /// Deterministic teardown: reap tracked processes, remove sandbox tree, verify clean diff.
    pub fn teardown(mut self) -> Result<bool, SandboxError> {
        self.teardown_inner()?;
        self.torn_down = true;
        Ok(!self.paths.root.exists() && !self.journal_path.exists())
    }

    fn teardown_inner(&mut self) -> Result<(), SandboxError> {
        for pid in read_terminal_pids(&self.paths.root) {
            let _ = terminate_pid(pid);
        }
        for pid in &self.journal.pids {
            let _ = terminate_pid(*pid);
        }
        if self.paths.root.exists() {
            remove_dir_all_force(&self.paths.root)?;
        }
        if self.paths.root.exists() {
            return Err(SandboxError::ResidualDirectory(self.paths.root.clone()));
        }
        if self.journal_path.exists() {
            fs::remove_file(&self.journal_path)?;
        }
        Ok(())
    }
}

impl Drop for SandboxRun {
    fn drop(&mut self) {
        if !self.torn_down {
            let _ = self.teardown_inner();
            self.torn_down = true;
        }
    }
}

fn remove_dir_all_force(path: &Path) -> Result<(), std::io::Error> {
    if !path.exists() {
        return Ok(());
    }
    if fs::remove_dir_all(path).is_ok() {
        return Ok(());
    }
    relax_permissions_recursive(path);
    fs::remove_dir_all(path)
}

fn relax_permissions_recursive(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = meta.permissions();
            let mode = perms.mode();
            let target = if meta.is_dir() {
                mode | 0o700
            } else {
                mode | 0o600
            };
            if target != mode {
                perms.set_mode(target);
                let _ = fs::set_permissions(path, perms);
            }
        }
        #[cfg(not(unix))]
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
        if meta.is_dir() {
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    relax_permissions_recursive(&entry.path());
                }
            }
        }
    }
}

fn read_terminal_pids(sandbox_root: &Path) -> Vec<u32> {
    let path = sandbox_root.join("terminal_pids.txt");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect()
}

fn persist_journal(path: &Path, journal: &RunJournal) -> Result<(), SandboxError> {
    let bytes = serde_json::to_vec_pretty(journal)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)?;
    Ok(())
}

#[cfg(unix)]
fn terminate_pid(pid: u32) -> bool {
    let pgid = format!("-{pid}");
    let killed_group = Command::new("/usr/bin/kill")
        .args(["-s", "KILL", "--", &pgid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if killed_group {
        return true;
    }
    Command::new("/usr/bin/kill")
        .args(["-s", "KILL", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn terminate_pid(pid: u32) -> bool {
    Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tempfile::tempdir;

    #[test]
    fn sandbox_env_clear_and_sigkill_crash_recovery_idempotency() {
        let started = Instant::now();
        let state_tmp = tempdir().expect("temp state dir");
        let state_dir = state_tmp.path();

        // Simulate Run #1 starting a long-running child process and crashing mid-flight without Drop/teardown.
        let mut run1 = SandboxRun::create(state_dir, "test/crash-fixture").expect("run1 create");
        let run1_root = run1.paths.root.clone();
        let mut child1 = run1
            .spawn_tracked("sleep", &["30".to_string()], &BTreeMap::new())
            .expect("spawn sleep");

        // Forget run1 to simulate abrupt SIGKILL of the parent repoforge process.
        std::mem::forget(run1);
        assert!(run1_root.exists(), "crashed run1 root exists before GC");

        // Run #2 begins: must sweep Run #1 orphans immediately via SIGKILL before executing.
        let gc = SandboxRun::gc_orphans(state_dir).expect("gc orphans");
        assert_eq!(gc.journals_swept, 1);
        assert_eq!(gc.pids_terminated, 1);
        assert_eq!(gc.dirs_removed, 1);
        assert!(
            !run1_root.exists(),
            "run1 sandbox dir must be removed by GC"
        );

        let status1 = child1.wait().expect("reap killed child1");
        assert!(
            !status1.success(),
            "child1 must be terminated by SIGKILL, not normal exit"
        );
        assert!(
            started.elapsed().as_secs() < 5,
            "orphan kill must be immediate, not wait for 30s sleep"
        );

        // Execute Run #2 and verify env_clear() strips host secrets & isolates HOME.
        std::env::set_var("REPOFORGE_HOST_SECRET_CANARY", "DO_NOT_LEAK");
        let mut run2 = SandboxRun::create(state_dir, "test/crash-fixture").expect("run2 create");
        let run2_home = run2.paths.home.clone();
        let out = run2
            .run_command(
                "sh",
                &[
                    "-c".to_string(),
                    "printf 'HOME=%s|SECRET=%s' \"$HOME\" \"${REPOFORGE_HOST_SECRET_CANARY:-}\""
                        .to_string(),
                ],
                &BTreeMap::new(),
            )
            .expect("run2 command");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout, format!("HOME={}|SECRET=", run2_home.display()));

        let clean = run2.teardown().expect("run2 teardown");
        assert!(clean, "teardown must leave zero residual dirs or journals");
    }

    #[test]
    fn sandbox_teardown_removes_readonly_files_cleanly() {
        let state_tmp = tempdir().expect("temp state dir");
        let run = SandboxRun::create(state_tmp.path(), "test/readonly-fixture").expect("create");
        let ro_dir = run.paths.work_dir.join(".git").join("objects").join("pack");
        fs::create_dir_all(&ro_dir).expect("create pack dir");
        let ro_file = ro_dir.join("pack-deadbeef.idx");
        fs::write(&ro_file, b"readonly-pack-bytes").expect("write pack file");

        let mut file_perms = fs::metadata(&ro_file).unwrap().permissions();
        file_perms.set_readonly(true);
        fs::set_permissions(&ro_file, file_perms).expect("set file readonly");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555))
                .expect("set dir readonly");
        }

        let clean = run
            .teardown()
            .expect("teardown must relax readonly permissions and clean up");
        assert!(clean, "teardown_diff_clean must be true for readonly trees");
    }

    #[tokio::test]
    async fn sandbox_run_command_async_timeout_kills_hanging_child() {
        let started = Instant::now();
        let state_tmp = tempdir().expect("temp state dir");
        let mut run = SandboxRun::create(state_tmp.path(), "test/timeout-fixture").expect("create");
        let err = run
            .run_command_async_timeout(
                "sleep",
                &["30".to_string()],
                &BTreeMap::new(),
                std::time::Duration::from_secs(1),
            )
            .await
            .expect_err("sleep 30 must time out after 1s");
        assert!(
            matches!(err, SandboxError::CommandTimeout(1)),
            "expected CommandTimeout(1), got {err:?}"
        );
        assert!(
            started.elapsed().as_secs() < 5,
            "timeout must terminate hanging child immediately"
        );
        let clean = run.teardown().expect("teardown after timeout");
        assert!(clean, "teardown must remain clean after timeout");
    }

    #[test]
    fn sandbox_teardown_kills_detached_terminal_pids_recorded_in_file() {
        let started = Instant::now();
        let state_tmp = tempdir().expect("temp state dir");
        let run =
            SandboxRun::create(state_tmp.path(), "test/terminal-pid-fixture").expect("create");

        // Simulate a detached desktop terminal / dev server writing its own PID into terminal_pids.txt.
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().expect("spawn simulated terminal process");
        fs::write(
            run.paths.root.join("terminal_pids.txt"),
            format!(
                "{}
",
                child.id()
            ),
        )
        .expect("write terminal_pids.txt");

        let clean = run.teardown().expect("teardown must kill terminal pids");
        assert!(clean, "sandbox root and journal must be cleanly removed");
        let status = child.wait().expect("reap terminated simulated terminal");
        assert!(
            !status.success(),
            "simulated terminal process must be SIGKILLed"
        );
        assert!(
            started.elapsed().as_secs() < 5,
            "teardown must kill detached terminal immediately"
        );
    }
}
