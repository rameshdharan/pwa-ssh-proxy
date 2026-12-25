import { base64ToBytes, bytesToBase64 } from "../crypto/ssh-wire";
import type { TerminalSession } from "../ssh/session-manager";
import type { SFTPEntry } from "../ssh/ws-client";
import { escapeHTML, openModal, showToast } from "./modals";

export class SFTPDrawer {
  private el: HTMLDivElement;
  private currentPath = ".";
  private entries: SFTPEntry[] = [];
  private showHidden = false;
  private loading = false;
  private transferLabel = "";
  private transferPct = 0;

  constructor(
    private readonly session: TerminalSession,
    private readonly onClose: () => void,
  ) {
    this.el = document.createElement("div");
    this.el.className = "sftp-overlay";
    this.render();
    void this.loadDirectory("");
  }

  getElement(): HTMLDivElement {
    return this.el;
  }

  private async loadDirectory(dirPath: string): Promise<void> {
    this.loading = true;
    this.render();
    const res = await this.session.client.sftpCall({ op: "list", path: dirPath });
    this.loading = false;
    if (!res.ok) {
      showToast(res.error || "Failed to list directory", "error");
      this.render();
      return;
    }
    this.currentPath = res.path || dirPath || "/";
    this.entries = res.entries ?? [];
    this.render();
  }

  private parentPath(p: string): string {
    if (!p || p === "/") return "/";
    const trimmed = p.replace(/\/+$/, "");
    const idx = trimmed.lastIndexOf("/");
    if (idx <= 0) return "/";
    return trimmed.slice(0, idx);
  }

  private joinPath(dir: string, name: string): string {
    if (dir === "/") return "/" + name;
    return dir.replace(/\/+$/, "") + "/" + name;
  }

  private async downloadFile(entry: SFTPEntry): Promise<void> {
    this.transferLabel = `Downloading ${entry.name}...`;
    this.transferPct = 5;
    this.render();

    const chunks: Uint8Array[] = [];
    let offset = 0;
    const chunkSize = 256 * 1024;
    let total = entry.size || 1;

    try {
      while (true) {
        const res = await this.session.client.sftpCall({
          op: "read",
          path: entry.path,
          offset,
          length: chunkSize,
        });
        if (!res.ok) {
          throw new Error(res.error || "Download failed");
        }
        if (res.size) total = res.size;
        const bytes = res.data_b64 ? base64ToBytes(res.data_b64) : new Uint8Array(0);
        if (bytes.length > 0) {
          chunks.push(bytes);
          offset += bytes.length;
        }
        this.transferPct = Math.min(100, Math.round((offset / Math.max(total, 1)) * 100));
        this.render();
        if (res.eof || bytes.length === 0) break;
      }

      const blobParts = chunks.map((c) => {
        const ab = new ArrayBuffer(c.byteLength);
        new Uint8Array(ab).set(c);
        return ab;
      });
      const blob = new Blob(blobParts, { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = entry.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast(`Downloaded ${entry.name}`, "success");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Download failed", "error");
    } finally {
      this.transferLabel = "";
      this.transferPct = 0;
      this.render();
    }
  }

  private async uploadFiles(files: FileList): Promise<void> {
    for (const file of Array.from(files)) {
      const dest = this.joinPath(this.currentPath, file.name);
      this.transferLabel = `Uploading ${file.name}...`;
      this.transferPct = 2;
      this.render();

      const init = await this.session.client.sftpCall({ op: "write_init", path: dest });
      if (!init.ok || !init.upload_id) {
        showToast(init.error || `Failed to start upload for ${file.name}`, "error");
        continue;
      }
      const uploadId = init.upload_id;
      const chunkSize = 128 * 1024;
      let offset = 0;
      let failed = false;

      try {
        while (offset < file.size) {
          const slice = new Uint8Array(await file.slice(offset, offset + chunkSize).arrayBuffer());
          const chunkRes = await this.session.client.sftpCall({
            op: "write_chunk",
            upload_id: uploadId,
            data_b64: bytesToBase64(slice),
          });
          if (!chunkRes.ok) {
            throw new Error(chunkRes.error || "Chunk upload failed");
          }
          offset += slice.length;
          this.transferPct = Math.min(100, Math.round((offset / Math.max(file.size, 1)) * 100));
          this.render();
        }
        const fin = await this.session.client.sftpCall({ op: "write_finish", upload_id: uploadId });
        if (!fin.ok) throw new Error(fin.error || "Finish upload failed");
        showToast(`Uploaded ${file.name}`, "success");
      } catch (err) {
        failed = true;
        await this.session.client.sftpCall({ op: "write_abort", upload_id: uploadId });
        showToast(err instanceof Error ? err.message : `Upload failed: ${file.name}`, "error");
      }
      if (failed) break;
    }

    this.transferLabel = "";
    this.transferPct = 0;
    await this.loadDirectory(this.currentPath);
  }

  private async previewTextFile(entry: SFTPEntry): Promise<void> {
    if (entry.size > 256 * 1024) {
      showToast("File is larger than 256 KB — use Download instead", "info");
      return;
    }
    const res = await this.session.client.sftpCall({
      op: "read",
      path: entry.path,
      offset: 0,
      length: 256 * 1024,
    });
    if (!res.ok) {
      showToast(res.error || "Cannot preview file", "error");
      return;
    }
    const text = new TextDecoder().decode(res.data_b64 ? base64ToBytes(res.data_b64) : new Uint8Array());
    openModal((close, card) => {
      card.style.maxWidth = "680px";
      card.innerHTML = `
        <div class="modal-header">
          <h2 class="mono" style="font-size:14px;">${escapeHTML(entry.name)}</h2>
          <button type="button" class="btn btn-sm" id="prev-close">Close</button>
        </div>
        <pre style="margin:0;max-height:60dvh;overflow:auto;background:var(--bg-base);padding:12px;border-radius:8px;border:1px solid var(--border-subtle);font-family:var(--font-mono);font-size:12px;white-space:pre-wrap;word-break:break-word;">${escapeHTML(text)}</pre>
      `;
      card.querySelector("#prev-close")!.addEventListener("click", close);
    });
  }

  private promptMkdir(): void {
    openModal((close, card) => {
      card.innerHTML = `
        <div class="modal-header"><h2>New Folder</h2></div>
        <form id="mkdir-form" style="display:flex;flex-direction:column;gap:12px;">
          <div class="field">
            <label class="field-label" for="mkdir-name">Folder Name</label>
            <input id="mkdir-name" class="input mono" placeholder="new-folder" required />
          </div>
          <div class="modal-footer">
            <button type="button" class="btn" id="mkdir-cancel">Cancel</button>
            <button type="submit" class="btn btn-primary">Create</button>
          </div>
        </form>
      `;
      card.querySelector("#mkdir-cancel")!.addEventListener("click", close);
      card.querySelector("#mkdir-form")!.addEventListener("submit", async (e) => {
        e.preventDefault();
        const name = (card.querySelector("#mkdir-name") as HTMLInputElement).value.trim();
        if (!name) return;
        const res = await this.session.client.sftpCall({
          op: "mkdir",
          path: this.joinPath(this.currentPath, name),
        });
        close();
        if (!res.ok) showToast(res.error || "mkdir failed", "error");
        else {
          showToast(`Created ${name}`, "success");
          await this.loadDirectory(this.currentPath);
        }
      });
    });
  }

  private promptRename(entry: SFTPEntry): void {
    openModal((close, card) => {
      card.innerHTML = `
        <div class="modal-header"><h2>Rename Item</h2></div>
        <form id="rename-form" style="display:flex;flex-direction:column;gap:12px;">
          <div class="field">
            <label class="field-label" for="rename-input">New Name</label>
            <input id="rename-input" class="input mono" value="${escapeHTML(entry.name)}" required />
          </div>
          <div class="modal-footer">
            <button type="button" class="btn" id="ren-cancel">Cancel</button>
            <button type="submit" class="btn btn-primary">Rename</button>
          </div>
        </form>
      `;
      card.querySelector("#ren-cancel")!.addEventListener("click", close);
      card.querySelector("#rename-form")!.addEventListener("submit", async (e) => {
        e.preventDefault();
        const name = (card.querySelector("#rename-input") as HTMLInputElement).value.trim();
        if (!name || name === entry.name) {
          close();
          return;
        }
        const res = await this.session.client.sftpCall({
          op: "rename",
          path: entry.path,
          new_path: this.joinPath(this.currentPath, name),
        });
        close();
        if (!res.ok) showToast(res.error || "Rename failed", "error");
        else {
          showToast(`Renamed to ${name}`, "success");
          await this.loadDirectory(this.currentPath);
        }
      });
    });
  }

  private promptDelete(entry: SFTPEntry): void {
    openModal((close, card) => {
      card.innerHTML = `
        <div class="modal-header"><h2>Delete ${entry.is_dir ? "Folder" : "File"}</h2></div>
        <p style="margin:0;color:var(--text-secondary);">
          Permanently delete <span class="mono" style="color:var(--text-primary)">${escapeHTML(entry.path)}</span>?
        </p>
        <div class="modal-footer">
          <button type="button" class="btn" id="del-cancel">Cancel</button>
          <button type="button" class="btn btn-danger" id="del-confirm">Delete</button>
        </div>
      `;
      card.querySelector("#del-cancel")!.addEventListener("click", close);
      card.querySelector("#del-confirm")!.addEventListener("click", async () => {
        const res = await this.session.client.sftpCall({
          op: "delete",
          path: entry.path,
          recursive: entry.is_dir,
        });
        close();
        if (!res.ok) showToast(res.error || "Delete failed", "error");
        else {
          showToast(`Deleted ${entry.name}`, "success");
          await this.loadDirectory(this.currentPath);
        }
      });
    });
  }

  private render(): void {
    const visible = this.entries.filter((e) => this.showHidden || !e.name.startsWith("."));

    this.el.innerHTML = `
      <div class="sftp-header">
        <button type="button" class="btn btn-sm" id="sftp-close">← Terminal</button>
        <button type="button" class="btn btn-sm" id="sftp-up" title="Parent directory">↑ Up</button>
        <form class="sftp-path-form" id="sftp-path-form">
          <input class="input mono" id="sftp-path-input" value="${escapeHTML(this.currentPath)}" style="padding:6px 10px;font-size:13px;" />
          <button type="submit" class="btn btn-sm">Go</button>
        </form>
        <label class="btn btn-sm btn-primary" style="cursor:pointer;">
          Upload
          <input type="file" id="sftp-upload-input" multiple style="display:none;" />
        </label>
        <button type="button" class="btn btn-sm" id="sftp-mkdir">+ Folder</button>
        <button type="button" class="btn btn-sm" id="sftp-hidden">${this.showHidden ? "Hide .*" : "Show .*"}</button>
        <button type="button" class="btn btn-sm" id="sftp-refresh">↻</button>
      </div>

      ${
        this.transferLabel
          ? `<div style="padding:6px 14px;background:var(--bg-elevated);border-bottom:1px solid var(--border-subtle);font-size:12px;color:var(--accent-bright);">
               ${escapeHTML(this.transferLabel)} (${this.transferPct}%)
               <div class="progress-bar" style="margin-top:5px;"><div class="progress-bar-fill" style="width:${this.transferPct}%"></div></div>
             </div>`
          : ""
      }

      <div class="sftp-list" id="sftp-list">
        ${
          this.loading
            ? `<div class="empty-state">Loading remote directory...</div>`
            : visible.length === 0
              ? `<div class="empty-state">Directory is empty</div>`
              : visible
                  .map(
                    (e, i) => `
                  <div class="sftp-item" data-idx="${i}">
                    <span aria-hidden="true">${e.is_dir ? "📁" : e.is_link ? "🔗" : "📄"}</span>
                    <span class="sftp-item-name ${e.is_dir ? "is-dir" : ""}" data-act="open">${escapeHTML(e.name)}</span>
                    <span class="sftp-item-meta">${e.is_dir ? "DIR" : formatSize(e.size)} · ${escapeHTML(e.mode)}</span>
                    <div class="sftp-item-actions">
                      ${!e.is_dir ? `<button type="button" class="btn btn-sm" data-act="download" title="Download">↓</button>` : ""}
                      <button type="button" class="btn btn-sm" data-act="rename" title="Rename">✎</button>
                      <button type="button" class="btn btn-sm btn-danger" data-act="delete" title="Delete">✕</button>
                    </div>
                  </div>`,
                  )
                  .join("")
        }
      </div>
    `;

    this.el.querySelector("#sftp-close")!.addEventListener("click", () => this.onClose());
    this.el.querySelector("#sftp-up")!.addEventListener("click", () => {
      void this.loadDirectory(this.parentPath(this.currentPath));
    });
    this.el.querySelector("#sftp-refresh")!.addEventListener("click", () => {
      void this.loadDirectory(this.currentPath);
    });
    this.el.querySelector("#sftp-mkdir")!.addEventListener("click", () => this.promptMkdir());
    this.el.querySelector("#sftp-hidden")!.addEventListener("click", () => {
      this.showHidden = !this.showHidden;
      this.render();
    });
    this.el.querySelector("#sftp-path-form")!.addEventListener("submit", (e) => {
      e.preventDefault();
      const p = (this.el.querySelector("#sftp-path-input") as HTMLInputElement).value.trim();
      if (p) void this.loadDirectory(p);
    });
    this.el.querySelector("#sftp-upload-input")!.addEventListener("change", (e) => {
      const files = (e.target as HTMLInputElement).files;
      if (files && files.length > 0) void this.uploadFiles(files);
    });

    this.el.querySelectorAll<HTMLElement>(".sftp-item").forEach((row) => {
      const entry = visible[Number(row.dataset.idx)];
      if (!entry) return;
      row.querySelector('[data-act="open"]')?.addEventListener("click", () => {
        if (entry.is_dir) void this.loadDirectory(entry.path);
        else void this.previewTextFile(entry);
      });
      row.querySelector('[data-act="download"]')?.addEventListener("click", () => {
        void this.downloadFile(entry);
      });
      row.querySelector('[data-act="rename"]')?.addEventListener("click", () => this.promptRename(entry));
      row.querySelector('[data-act="delete"]')?.addEventListener("click", () => this.promptDelete(entry));
    });
  }
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
