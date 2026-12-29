use anyhow::{bail, Context, Result};
use std::process::Command;

/// Portable child-process supervision only. This backend does not claim OS-level
/// file or network interception. Enforcement requests fail closed until a real
/// platform backend is installed.
pub fn watch(command: &[String], kill_on_leak: bool) -> Result<()> {
    let (program,args) = command.split_first().context("missing child command")?;
    if kill_on_leak { bail!("--kill-on-leak requires a platform enforcement backend; refusing an unenforced run"); }
    let status = Command::new(program).args(args).status().with_context(|| format!("starting {program}"))?;
    if !status.success() { bail!("child process exited with {status}"); }
    Ok(())
}
