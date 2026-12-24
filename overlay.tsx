// The page as a full-size layer above the thread panes.
// It does not touch the bb layout: the layer covers <main>, and the panes below stay as they were.
import { useCallback, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from "react";
import type { CSSProperties, ReactNode } from "react";
import { createPortal } from "react-dom";
import { Button } from "@/components/ui/button";
import { usePortalScopeProps } from "@/lib/portal-scope";

export const TITLE = "Security Audit";
const NAV_ID = "security-audit/audit";

let open = false;
const listeners = new Set<() => void>();
export const closeOverlay = () => setOpen(false);
function setOpen(next: boolean) {
  if (open === next) return;
  open = next;
  for (const l of listeners) l();
}
const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => void listeners.delete(l);
};

const main = () => document.querySelector<HTMLElement>("main");
const NAV = 'nav[aria-label="Sidebar navigation"], [data-sidebar-navigation-placement]';

/** Is this a click on our sidebar item? The narrow rail has an id, the full list only a label. */
function isOurItem(target: Element): boolean {
  const id = target.closest("[data-nav-rail-item]")?.getAttribute("data-nav-rail-item");
  if (id != null) return id === NAV_ID;
  const button = target.closest<HTMLElement>("button, a");
  if (button === null || button.closest(NAV) === null) return false;
  const label = (button.getAttribute("aria-label") ?? button.innerText).trim();
  return label === TITLE || label.startsWith(`${TITLE}, `);
}

/** Catches the click on the sidebar item. Cmd/Ctrl-click and phones open the regular page. */
export function mountOpener({ signal }: { signal: AbortSignal }) {
  const onClick = (e: MouseEvent) => {
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    if (!(e.target instanceof Element) || main() === null) return;
    if (window.matchMedia("(max-width: 767px)").matches) return;
    if (!isOurItem(e.target)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    setOpen(!open);
  };
  window.addEventListener("click", onClick, { capture: true });
  const dispose = () => {
    window.removeEventListener("click", onClick, { capture: true });
    setOpen(false);
  };
  signal.addEventListener("abort", dispose, { once: true });
  return dispose;
}

function Layer({ children }: { children: ReactNode }) {
  const scope = usePortalScopeProps();
  const root = useRef<HTMLDivElement>(null);
  const [left, setLeft] = useState(() => main()?.getBoundingClientRect().left ?? 0);
  const close = useCallback(() => setOpen(false), []);

  // The layer takes the place of the panes and follows the sidebar width.
  useLayoutEffect(() => {
    const el = main();
    if (el === null) return;
    const place = () => setLeft(el.getBoundingClientRect().left);
    place();
    const observer = new ResizeObserver(place);
    observer.observe(el);
    window.addEventListener("resize", place);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", place);
    };
  }, []);

  // While the layer is open the panes take no input; focus returns on close.
  useEffect(() => {
    const el = main();
    const back = document.activeElement;
    const hadFocus = el !== null && el.contains(back);
    if (el !== null) el.inert = true;
    root.current?.focus({ preventScroll: true });
    return () => {
      if (el !== null) el.inert = false;
      if (hadFocus && back instanceof HTMLElement && back.isConnected) back.focus({ preventScroll: true });
    };
  }, []);

  useEffect(() => {
    const path = location.pathname;
    const onMove = () => location.pathname !== path && close();
    const onClick = (e: MouseEvent) => {
      if (!(e.target instanceof Element)) return;
      if (isOurItem(e.target)) return;
      if (e.target.closest("[data-sidebar] a[href], [data-nav-rail-item]") !== null) close();
    };
    const onKey = (e: KeyboardEvent) => {
      if (!e.isTrusted) return;
      const dialog = document.querySelector('[role="dialog"][data-state="open"]:not([data-security-audit])');
      if (dialog !== null) return;
      const closeTab = (e.metaKey || e.ctrlKey) && e.code === "KeyW" && !e.shiftKey && !e.altKey;
      if (e.key !== "Escape" && !closeTab) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      close();
    };
    const nav = (window as { navigation?: EventTarget }).navigation;
    nav?.addEventListener("currententrychange", onMove);
    window.addEventListener("popstate", onMove);
    document.addEventListener("click", onClick);
    window.addEventListener("keydown", onKey, { capture: true });
    return () => {
      nav?.removeEventListener("currententrychange", onMove);
      window.removeEventListener("popstate", onMove);
      document.removeEventListener("click", onClick);
      window.removeEventListener("keydown", onKey, { capture: true });
    };
  }, [close]);

  // role=dialog with data-state=open turns off bb hotkeys for the panes below.
  return createPortal(
    <div
      {...scope}
      ref={root}
      role="dialog"
      aria-label={TITLE}
      data-state="open"
      data-security-audit=""
      tabIndex={-1}
      className="fixed inset-y-0 right-0 z-40 flex flex-col bg-background text-foreground outline-none"
      style={{ left, WebkitAppRegion: "no-drag" } as CSSProperties}
    >
      <header
        className="flex h-12 shrink-0 items-center justify-between border-b border-border pr-3"
        // Sidebar collapsed: leave room for the macOS window buttons.
        style={{ paddingLeft: left < 80 ? 132 : 20 }}
      >
        <h1 className="text-sm font-medium">{TITLE}</h1>
        <Button variant="ghost" size="sm" onClick={close}>
          ✕ Close
        </Button>
      </header>
      <div className="flex min-h-0 flex-1 flex-col">{children}</div>
    </div>,
    document.body,
  );
}

export function AuditOverlay({ render }: { render: () => ReactNode }) {
  const isOpen = useSyncExternalStore(subscribe, () => open);
  return isOpen ? <Layer>{render()}</Layer> : null;
}
