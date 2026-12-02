import { act } from "react";
import LoginForm from "./components/LoginForm";
import ConfigurePanel from "./components/ConfigurePanel";
import { useI18n, I18nProvider } from "./i18n";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

function Probe() {
  const { language, t } = useI18n();
  return (
    <>
      <span data-testid="language">{language}</span>
      <h1>{t("login.title")}</h1>
    </>
  );
}

describe("i18n and UI smoke tests", () => {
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

  it("renders English login title", () => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    act(() => {
      root?.render(
        <I18nProvider>
          <Probe />
        </I18nProvider>
      );
    });
    expect(container.querySelector("h1")?.textContent).toBe("UFW Administration Login");
  });

  it("renders LoginForm and ConfigurePanel cleanly", () => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    act(() => {
      root?.render(
        <I18nProvider>
          <LoginForm onLogin={() => {}} />
          <ConfigurePanel
            status={{ status: "running" }}
            diagnostics={{}}
            rulesCount={1}
            apiAction={() => {}}
          />
        </I18nProvider>
      );
    });
    expect(container.querySelector("h2")?.textContent).toBe("UFW Administration");
    expect(container.textContent).toContain("Status:");
    expect(container.textContent).toContain("Disable");
  });
});
