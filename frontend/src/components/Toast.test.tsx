import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";
import { ToastProvider, useToast } from "./Toast";

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

function Trigger() {
  const { showToast } = useToast();
  return (
    <button type="button" onClick={() => showToast("Rule saved", "success", 0)}>
      Trigger
    </button>
  );
}

describe("ToastProvider", () => {
  let root: Root | null = null;
  let container: HTMLDivElement | null = null;

  afterEach(() => {
    if (root) {
      act(() => root?.unmount());
      root = null;
    }
    if (container) {
      container.remove();
      container = null;
    }
  });

  it("renders and dismisses toast notifications without blocking UI", () => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    act(() => {
      root?.render(
        <ToastProvider>
          <Trigger />
        </ToastProvider>
      );
    });

    const triggerBtn = container.querySelector("button") as HTMLButtonElement;
    act(() => {
      triggerBtn.click();
    });
    expect(container.textContent).toContain("Rule saved");

    const closeBtn = container.querySelector('button[aria-label="Dismiss notification"]') as HTMLButtonElement;
    act(() => {
      closeBtn.click();
    });
    expect(container.textContent).not.toContain("Rule saved");
  });
});
