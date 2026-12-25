import { listKnownHosts, removeKnownHost } from "../storage/db";
import { escapeHTML, showToast } from "./modals";

export async function renderKnownHostsView(container: HTMLElement): Promise<void> {
  const hosts = await listKnownHosts();

  container.innerHTML = `
    <div class="view-scroll">
      <div class="view-container">
        <div class="page-header">
          <div>
            <h1>Known Hosts (TOFU)</h1>
            <p>Trusted SSH server host key fingerprints stored locally on this device.</p>
          </div>
        </div>

        ${
          hosts.length === 0
            ? `<div class="empty-state">
                 <div style="font-size:15px;font-weight:600;color:var(--text-primary);">No Trusted Hosts Yet</div>
                 <div style="font-size:13px;">When you connect to a server for the first time, its host key fingerprint is verified and saved here.</div>
               </div>`
            : `<div style="display:flex;flex-direction:column;gap:10px;">
                 ${hosts
                   .map(
                     (h) => `
                   <article class="key-row" data-hp="${escapeHTML(h.hostPort)}">
                     <div class="key-row-top">
                       <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                         <strong class="mono">${escapeHTML(h.hostPort)}</strong>
                         <span class="badge mono">${escapeHTML(h.keyType)}</span>
                       </div>
                       <button type="button" class="btn btn-sm btn-danger" data-act="remove">Remove</button>
                     </div>
                     <div class="key-fingerprint">${escapeHTML(h.fingerprint)}</div>
                     <div style="font-size:11.5px;color:var(--text-muted);">
                       Trusted ${new Date(h.trustedAt).toLocaleString()}
                     </div>
                   </article>`,
                   )
                   .join("")}
               </div>`
        }
      </div>
    </div>
  `;

  container.querySelectorAll<HTMLElement>(".key-row").forEach((row) => {
    const hp = row.dataset.hp!;
    row.querySelector('[data-act="remove"]')?.addEventListener("click", async () => {
      await removeKnownHost(hp);
      showToast(`Removed ${hp} from known hosts`, "info");
      await renderKnownHostsView(container);
    });
  });
}
