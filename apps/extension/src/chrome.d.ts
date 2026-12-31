// The browser interfaces that Arg's extension uses, and no others, so that a new one shows up in a
// review. Chrome's documentation: https://developer.chrome.com/docs/extensions/reference/api
// Firefox has the same ones under the same name, unless a comment says otherwise.

declare namespace chrome {
  interface Event<F extends (...args: never[]) => void> {
    addListener(callback: F): void;
  }

  namespace runtime {
    const id: string;
    /** Set while a listener runs whose port broke. Reading it also keeps it out of the console. */
    const lastError: { message?: string } | undefined;
    function getURL(path: string): string;
    function connectNative(application: string): Port;
    function getContexts(filter: { contextTypes: 'POPUP'[] }): Promise<unknown[]>;
    /** Who sent a message, as the browser has it. */
    interface Sender {
      id?: string;
      origin?: string;
      frameId?: number;
      tab?: tabs.Tab;
    }
    /** From the extension's own parts. The build checks that only the worker listens. */
    const onMessage: Event<(message: unknown, sender: Sender) => void>;
    function sendMessage(message: unknown): Promise<unknown>;
    const onInstalled: Event<() => void>;
    interface Port {
      onMessage: Event<(message: unknown) => void>;
      onDisconnect: Event<() => void>;
      postMessage(message: unknown): void;
      disconnect(): void;
    }
  }

  namespace tabs {
    interface Tab {
      id?: number;
      /** Only for a tab that the user's press gave access to. */
      url?: string;
    }
    function query(q: {
      active: boolean;
      currentWindow?: boolean;
      /** For the worker, which has no window of its own. */
      lastFocusedWindow?: boolean;
    }): Promise<Tab[]>;
    function create(properties: { url: string }): Promise<Tab>;
  }

  namespace extension {
    /** The windows of the extension's own open pages of this kind. */
    function getViews(filter: { type: 'popup' }): Window[];
  }

  namespace scripting {
    interface Target {
      tabId: number;
      /** Every frame that the extension may enter. The browser leaves out the others. */
      allFrames?: boolean;
      /** A document, not a tab or a frame: the browser refuses once it is gone. */
      documentIds?: string[];
    }
    interface Result<T> {
      documentId: string;
      frameId: number;
      result?: T;
    }
    function executeScript(injection: {
      target: Target;
      /** Does not wait for a frame that is still loading. */
      injectImmediately?: boolean;
      files: string[];
    }): Promise<Result<unknown>[]>;
    function executeScript<A extends unknown[], T>(injection: {
      target: Target;
      injectImmediately?: boolean;
      func: (...args: A) => T;
      args?: A;
    }): Promise<Result<T>[]>;
    /** A script that the browser puts into every page that matches, where the extension has access. */
    interface ContentScript {
      id: string;
      js: string[];
      matches: string[];
      allFrames: boolean;
      runAt: 'document_idle';
    }
    interface Filter {
      ids: string[];
    }
    function getRegisteredContentScripts(filter: Filter): Promise<ContentScript[]>;
    function registerContentScripts(scripts: ContentScript[]): Promise<void>;
    function updateContentScripts(scripts: ContentScript[]): Promise<void>;
    function unregisterContentScripts(filter: Filter): Promise<void>;
  }

  namespace action {
    function openPopup(): Promise<void>;
    /** For one tab, until it goes to another page. */
    function setPopup(details: { tabId: number; popup: string }): Promise<void>;
    /** Its whole address. */
    function getPopup(details: { tabId: number }): Promise<string>;
    /** The few letters on the button, in every tab. */
    function setBadgeText(details: { text: string }): Promise<void>;
    function getBadgeText(details: Record<string, never>): Promise<string>;
  }

  namespace permissions {
    interface Permissions {
      origins?: string[];
    }
    const onAdded: Event<(added: Permissions) => void>;
    const onRemoved: Event<() => void>;
    /** Asks the user, unless they have agreed to the same before. Only after a press or a click. */
    function request(p: { origins: string[] }): Promise<boolean>;
    function contains(p: { origins: string[] }): Promise<boolean>;
    function getAll(): Promise<Permissions>;
    function remove(p: { origins: string[] }): Promise<boolean>;
  }

  /** In scripts that run in a page. Firefox has none, but gives every element a property. */
  const dom:
    | {
        /** Only the shadow trees that a page has made, not those inside the browser's own fields. */
        openOrClosedShadowRoot(element: Element): ShadowRoot | null;
      }
    | undefined;

  namespace commands {
    const onCommand: Event<(command: string, tab?: tabs.Tab) => void>;
    /** `shortcut` is empty if the browser gave the suggested keys to something else. */
    function getAll(): Promise<{ name?: string; shortcut?: string }[]>;
  }
}
