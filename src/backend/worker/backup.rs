//! Selective message cleanup, SQLCipher-safe local `.zfbackup` backup/restore,
//! and encrypted `.zftransfer` device-to-device history export/import.

use super::*;
use crate::archive::backup::{BackupOptions, PreparedRestore};
use crate::archive::cleanup::SelectiveCleanFilter;
use crate::archive::transfer::TransferOptions;

impl Worker {
    fn normalize_cleanup_filter(&self, mut filter: SelectiveCleanFilter) -> SelectiveCleanFilter {
        if let Some(chat) = filter.chat.take() {
            let trimmed = chat.trim();
            if !trimmed.is_empty() {
                filter.chat = Some(self.canonical_str(trimmed));
            }
        }
        if let Some(sender) = filter.sender.take() {
            let trimmed = sender.trim();
            if !trimmed.is_empty() {
                filter.sender = Some(self.canonical_str(trimmed));
            }
        }
        filter
    }

    /// Counts messages and cached media matching `filter` without modifying the archive.
    pub(super) fn preview_selective_cleanup(&self, filter: SelectiveCleanFilter) {
        let filter = self.normalize_cleanup_filter(filter);
        let result = self
            .archive
            .preview_selective_cleanup(&filter, crate::util::now())
            .map_err(|error| error.to_string());
        self.emit(Event::SelectiveCleanupPreview(result));
    }

    /// Deletes matching archived messages, cleans up unreferenced cached media, and refreshes views.
    pub(super) fn execute_selective_cleanup(&mut self, filter: SelectiveCleanFilter) {
        let filter = self.normalize_cleanup_filter(filter);
        let result = self
            .archive
            .execute_selective_cleanup(&filter, crate::util::now(), self.me_pn.as_deref())
            .map_err(|error| error.to_string());
        match result {
            Ok(summary) => {
                if filter.delete_media_files && !summary.media_paths.is_empty() {
                    self.drop_cached_media(&summary.media_paths);
                }
                for chat in &summary.affected_chats {
                    self.emit(Event::ChatSharedChanged(chat.clone()));
                }
                self.emit_chats();
                self.emit(Event::SelectiveCleanupDone(Ok(summary)));
            }
            Err(error) => {
                self.emit(Event::SelectiveCleanupDone(Err(error)));
            }
        }
    }

    /// Exports an atomic `.zfbackup` ZIP bundle off the async runtime.
    pub(super) fn export_backup(&self, dest: PathBuf, options: BackupOptions) {
        let source_db = self.dirs.archive_db();
        let media_dir = self.dirs.media_cache_dir();
        let stickers_dir = self.dirs.saved_sticker_dir();
        let statuses_file = self.dirs.state.join("statuses.json");
        let me_pn = self.me_pn.clone();
        let events = self.events.clone();
        let waker = self.waker.clone();
        tokio::task::spawn_blocking(move || {
            let result = crate::archive::backup::export_backup(
                &source_db,
                &media_dir,
                &stickers_dir,
                &statuses_file,
                me_pn.as_deref(),
                &dest,
                &options,
            );
            let _ = events.send(Event::BackupDone(result));
            waker.wake();
        });
    }

    /// Validates, decrypts, and re-encrypts a `.zfbackup` bundle into a staging directory
    /// before handing it back to the worker thread via [`Command::RestorePrepared`].
    pub(super) fn restore_backup(&self, source: PathBuf, passphrase: Option<String>) {
        let target_db = self.dirs.archive_db();
        let commands = self.commands.clone();
        let waker = self.waker.clone();
        tokio::task::spawn_blocking(move || {
            let result =
                crate::archive::backup::prepare_restore(&source, passphrase.as_deref(), &target_db);
            let _ = commands.send(Command::RestorePrepared { result });
            waker.wake();
        });
    }

    /// Swaps the live SQLCipher archive on the worker thread, reopens it, repairs
    /// media paths, and re-emits full snapshots to the UI.
    pub(super) async fn restore_prepared(&mut self, result: Result<PreparedRestore, String>) {
        let prepared = match result {
            Ok(prepared) => prepared,
            Err(error) => {
                self.emit(Event::RestoreDone(Err(error)));
                return;
            }
        };

        self.stop_chat_export().await;

        let target_db = self.dirs.archive_db();
        let media_dir = self.dirs.media_cache_dir();
        let stickers_dir = self.dirs.saved_sticker_dir();
        let statuses_file = self.dirs.state.join("statuses.json");

        // Close the active SQLite/SQLCipher handle before swapping database files on disk.
        let placeholder = match Archive::in_memory() {
            Ok(archive) => archive,
            Err(error) => {
                crate::archive::backup::discard_prepared_restore(&prepared);
                self.emit(Event::RestoreDone(Err(format!(
                    "Could not prepare temporary archive handle: {error}"
                ))));
                return;
            }
        };
        let previous = std::mem::replace(&mut self.archive, placeholder);
        drop(previous);

        let finalize = crate::archive::backup::finalize_restore_files(
            &prepared,
            &target_db,
            &media_dir,
            &stickers_dir,
            &statuses_file,
        );
        crate::archive::backup::discard_prepared_restore(&prepared);

        match Archive::open(&target_db) {
            Ok(reopened) => {
                self.archive = reopened;
            }
            Err(error) => {
                log::error!("could not reopen archive after restore attempt: {error:#}");
                self.emit(Event::RestoreDone(Err(format!(
                    "Could not reopen restored archive: {error:#}"
                ))));
                return;
            }
        }

        match finalize {
            Ok(summary) => {
                self.relocate_media();
                self.load_state();
                self.emit_labels();
                self.emit(Event::Drafts(self.archive.drafts().unwrap_or_default()));
                self.emit_stickers();
                self.emit_starred();
                self.emit_call_log();
                self.emit(Event::RestoreDone(Ok(summary)));
            }
            Err(error) => {
                self.load_state();
                self.emit(Event::RestoreDone(Err(error)));
            }
        }
    }

    /// Exports an encrypted `.zftransfer` device-to-device history bundle (never `session.db`).
    pub(super) fn export_transfer(&self, dest: PathBuf, options: TransferOptions) {
        let source_db = self.dirs.archive_db();
        let media_dir = self.dirs.media_cache_dir();
        let me_pn = self.me_pn.clone();
        let events = self.events.clone();
        let waker = self.waker.clone();
        tokio::task::spawn_blocking(move || {
            let result = crate::archive::transfer::export_transfer(
                &source_db,
                &media_dir,
                me_pn.as_deref(),
                &dest,
                &options,
            );
            let _ = events.send(Event::TransferExportDone(result));
            waker.wake();
        });
    }

    /// Merges an encrypted `.zftransfer` bundle idempotently into the live archive.
    pub(super) fn import_transfer(&mut self, source: PathBuf, passphrase: String) {
        let dest_media_dir = self.dirs.media_cache_dir();
        match crate::archive::transfer::import_transfer_merge(
            &self.archive,
            &dest_media_dir,
            &source,
            &passphrase,
        ) {
            Ok(summary) => {
                self.relocate_media();
                self.load_state();
                self.emit_labels();
                self.emit(Event::Drafts(self.archive.drafts().unwrap_or_default()));
                self.emit_starred();
                self.emit(Event::TransferImportDone(Ok(summary)));
            }
            Err(error) => {
                self.emit(Event::TransferImportDone(Err(error)));
            }
        }
    }
}
