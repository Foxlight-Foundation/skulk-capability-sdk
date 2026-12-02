use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

use skulk_capability_kernel::journal::{
    Bounds, Journal, JournalError, Ownership, ensure_private_file,
};

#[test]
fn early_fence_precedes_journal_creation_and_preserves_its_inode() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("state");
    let marker = dir.join("native-jobs.json");
    drop(ensure_private_file(&marker).unwrap());
    fs::write(&marker, b"existing binding and uncertainty metadata").unwrap();
    let held = Ownership::acquire(&dir).unwrap();
    let lock = dir.join("supervisor.lock");
    #[cfg(unix)]
    let identity = fs::metadata(&lock).unwrap().ino();
    #[cfg(windows)]
    let identity = fs::metadata(&lock).unwrap().created().unwrap();
    let journal = dir.join("operations.sqlite");
    assert!(matches!(
        Journal::open(&journal, Bounds::default(), 100),
        Err(JournalError::Busy)
    ));
    assert!(!journal.exists());
    assert_eq!(
        fs::read(&marker).unwrap(),
        b"existing binding and uncertainty metadata"
    );
    drop(held);
    let next = Ownership::acquire(&dir).unwrap();
    #[cfg(unix)]
    assert_eq!(fs::metadata(&lock).unwrap().ino(), identity);
    #[cfg(windows)]
    assert_eq!(fs::metadata(&lock).unwrap().created().unwrap(), identity);
    assert_eq!(fs::metadata(&lock).unwrap().len(), 0);
    drop(next);
    Journal::open(&journal, Bounds::default(), 100).unwrap();
}

#[tokio::test]
async fn async_contention_does_not_block_the_control_executor() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("state");
    let held = Ownership::acquire(&dir).unwrap();
    let waiting = tokio::spawn(Ownership::open(dir.clone()));
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        tokio::time::sleep(std::time::Duration::from_millis(10)),
    )
    .await
    .unwrap();
    assert!(!waiting.is_finished());
    drop(held);
    let acquired = tokio::time::timeout(std::time::Duration::from_secs(3), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(acquired);
    Ownership::acquire(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn unsafe_directories_and_lock_files_are_refused_without_following_links() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    fs::create_dir(&target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let alias = root.path().join("alias");
    symlink(&target, &alias).unwrap();
    assert!(matches!(
        Ownership::acquire(&alias),
        Err(JournalError::PrivateDirectory)
    ));
    let secret = root.path().join("untouched");
    fs::write(&secret, b"do not open or replace").unwrap();
    let lock = target.join("supervisor.lock");
    symlink(&secret, &lock).unwrap();
    assert!(Ownership::acquire(&target).is_err());
    assert_eq!(fs::read(&secret).unwrap(), b"do not open or replace");
    fs::remove_file(&lock).unwrap();
    fs::write(&lock, b"").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        Ownership::acquire(&target),
        Err(JournalError::PrivateFile)
    ));
}

#[cfg(windows)]
#[test]
fn unsafe_directories_and_lock_files_are_refused_without_following_links() {
    let root = tempfile::tempdir().unwrap();
    let unprotected = root.path().join("unprotected");
    fs::create_dir(&unprotected).unwrap();
    assert!(matches!(
        Ownership::acquire(&unprotected),
        Err(JournalError::PrivateDirectory)
    ));
    let target = root.path().join("target");
    drop(ensure_private_file(&target.join("marker")).unwrap());
    let alias = root.path().join("alias");
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&alias)
        .arg(&target)
        .output()
        .unwrap()
        .status;
    assert!(status.success());
    assert!(matches!(
        Ownership::acquire(&alias),
        Err(JournalError::PrivateDirectory)
    ));
    let lock = target.join("supervisor.lock");
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&lock)
        .arg(&unprotected)
        .output()
        .unwrap()
        .status;
    assert!(status.success());
    assert!(matches!(
        Ownership::acquire(&target),
        Err(JournalError::PrivateFile)
    ));
    fs::remove_dir(&lock).unwrap();
    fs::write(&lock, b"").unwrap();
    assert!(matches!(
        Ownership::acquire(&target),
        Err(JournalError::PrivateFile)
    ));
}
