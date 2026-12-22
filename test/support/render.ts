/**
 * Renders a component that draws nothing with `react-dom`, so a hook's effects, refs and StrictMode remounts run as in
 * an app. `react-dom` is a required peer of `@privy-io/react-auth` (a pinned devDependency), so npm always installs it;
 * the few DOM objects React touches when nothing is drawn are faked here, so the tests need no DOM package.
 */
import { act, createElement, StrictMode, type FunctionComponent } from "react";
import { vi } from "vitest";

/** `react-dom/client`'s part used here: the package's own types (`@types/react-dom`) are not installed. */
interface ReactDomClient {
  createRoot(container: object): {
    render(element: ReturnType<typeof createElement>): void;
    unmount(): void;
  };
}

function fakeNode(nodeType: number, ownerDocument: object | null) {
  return {
    nodeType,
    nodeName: "DIV",
    tagName: "DIV",
    namespaceURI: "http://www.w3.org/1999/xhtml",
    ownerDocument,
    firstChild: null,
    textContent: "",
    addEventListener: () => {},
    removeEventListener: () => {},
  };
}

/**
 * Mounts `component` with `props`: `render` renders it again and `unmount` removes it, each with every effect run. The
 * faked globals stay for the test file (vitest runs each file in its own context).
 */
export async function mount<P extends object>(
  component: FunctionComponent<P>,
  props: P,
  options: { readonly strict?: boolean } = {},
) {
  const document = {
    ...fakeNode(9, null),
    defaultView: globalThis,
    activeElement: null,
  };
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", globalThis);
  vi.stubGlobal("document", document);
  vi.stubGlobal("HTMLIFrameElement", class {});
  const { createRoot } = (await import(
    "react-dom/client" as string
  )) as ReactDomClient;
  const root = createRoot(fakeNode(1, document));
  const render = (next: P) =>
    act(async () => {
      const element = createElement(component, next);
      root.render(
        options.strict ? createElement(StrictMode, null, element) : element,
      );
    });
  await render(props);
  return {
    render,
    unmount: () => act(async () => root.unmount()),
  };
}
