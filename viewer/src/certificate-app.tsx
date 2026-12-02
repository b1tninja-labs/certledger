import { type ReactNode, useState } from "react";
import { createRoot, type Root } from "react-dom/client";

import { CertificateView } from "./CertificateView.tsx";
import { TreeExplorer } from "./TreeExplorer.tsx";

const mount = document.getElementById("certificate-app");
const treeMount = document.getElementById("tree-app");
const scrim = document.getElementById("certificate-scrim");
let root: Root | null = null;

if (mount !== null) {
  root = createRoot(mount);
  const openOnLoad = mount.dataset.open;
  if (typeof openOnLoad === "string" && openOnLoad !== "") {
    void openCertificate(new URL(openOnLoad, window.location.href).href);
  }
  document.addEventListener("click", (event) => {
    const target = event.target;
    const link = target instanceof Element ? target.closest("a.cert") : null;
    if (!(link instanceof HTMLAnchorElement)) return;
    if (treeMount !== null && treeMount.contains(link)) return;
    event.preventDefault();
    document.querySelectorAll("a.cert.is-open").forEach((other) => {
      other.classList.remove("is-open");
      other.removeAttribute("aria-current");
    });
    link.classList.add("is-open");
    link.setAttribute("aria-current", "true");
    void openCertificate(link.href);
  });
  scrim?.addEventListener("click", conceal);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") conceal();
  });
}

if (treeMount !== null && mount !== null) {
  createRoot(treeMount).render(<Explorer />);
}

function Explorer() {
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <TreeExplorer
      selected={selected}
      onOpen={(sha) => {
        setSelected(sha);
        void openCertificate(new URL(`/cas/cert/${sha}`, window.location.href).href);
      }}
    />
  );
}

function reveal(): void {
  if (mount === null || !mount.classList.contains("drawer")) return;
  mount.hidden = false;
  mount.classList.add("is-open");
  if (scrim !== null) scrim.hidden = false;
}

function conceal(): void {
  if (mount === null || !mount.classList.contains("drawer")) return;
  mount.classList.remove("is-open");
  mount.hidden = true;
  if (scrim !== null) scrim.hidden = true;
}

function Frame({ children }: { children: ReactNode }) {
  if (mount === null || !mount.classList.contains("drawer")) return children;
  return (
    <>
      <div className="drawer-bar">
        <button type="button" onClick={conceal}>
          Close
        </button>
      </div>
      {children}
    </>
  );
}

async function openCertificate(url: string): Promise<void> {
  if (root === null || mount === null) return;
  reveal();
  root.render(
    <Frame>
      <article className="inspector">
        <h2>Certificate</h2>
        <p className="meta">Reading the stored bytes.</p>
      </article>
    </Frame>,
  );
  try {
    const response = await fetch(url, { headers: { Accept: "application/pkix-cert" } });
    if (!response.ok) {
      root.render(
        <Frame>
          <article className="inspector">
            <h2>Certificate</h2>
            <p className="certificate-error">The stored bytes were not returned.</p>
          </article>
        </Frame>,
      );
      return;
    }
    const bytes = new Uint8Array(await response.arrayBuffer());
    root.render(
      <Frame>
        <CertificateView der={bytes} />
      </Frame>,
    );
  } catch {
    root.render(
      <Frame>
        <article className="inspector">
          <h2>Certificate</h2>
          <p className="certificate-error">The stored bytes could not be read.</p>
        </article>
      </Frame>,
    );
  }
}
