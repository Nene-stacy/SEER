/**
 * SEER's own confirmation and question dialogs, used instead of the
 * browser's confirm() and prompt() boxes, which show the page address as a
 * title, cannot be styled, and show a typed password in plain text.
 *
 *   if (!(await confirmDialog({ title: "Delete this?", danger: true }))) return;
 *   const reason = await askDialog({ title: "Why?", label: "Reason" });
 *
 * <DialogHost /> is mounted once, in main.tsx.
 */

import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { AlertTriangle, HelpCircle, KeyRound, X } from "lucide-react";

interface ConfirmOptions {
  title: string;
  message?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  /** For actions that delete, disconnect or let SEER act for real. */
  danger?: boolean;
}

interface AskOptions extends ConfirmOptions {
  label: string;
  placeholder?: string;
  /** "password" hides what is typed. */
  inputType?: "text" | "password";
  multiline?: boolean;
  /** Refuse an empty answer. On by default. */
  required?: boolean;
}

type Request =
  | { kind: "confirm"; options: ConfirmOptions; resolve: (value: boolean) => void }
  | { kind: "ask"; options: AskOptions; resolve: (value: string | null) => void };

let show: ((request: Request) => void) | null = null;
const waiting: Request[] = [];

function open(request: Request) {
  if (show) {
    show(request);
  } else {
    waiting.push(request);
  }
}

/** Ask a yes/no question. Resolves true only when the person confirms. */
export function confirmDialog(options: ConfirmOptions): Promise<boolean> {
  return new Promise((resolve) => open({ kind: "confirm", options, resolve }));
}

/** Ask for a piece of text. Resolves null when the person cancels. */
export function askDialog(options: AskOptions): Promise<string | null> {
  return new Promise((resolve) => open({ kind: "ask", options, resolve }));
}

export function DialogHost() {
  const [queue, setQueue] = useState<Request[]>([]);

  useEffect(() => {
    show = (request) => setQueue((current) => [...current, request]);

    if (waiting.length) {
      setQueue((current) => [...current, ...waiting.splice(0)]);
    }

    return () => {
      show = null;
    };
  }, []);

  const current = queue[0];

  if (!current) return null;

  const finish = (value: boolean | string | null) => {
    if (current.kind === "confirm") {
      current.resolve(Boolean(value));
    } else {
      current.resolve(typeof value === "string" ? value : null);
    }

    setQueue((rest) => rest.slice(1));
  };

  return <DialogBox key={queue.length + current.options.title} request={current} onFinish={finish} />;
}

function DialogBox({
  request,
  onFinish,
}: {
  request: Request;
  onFinish: (value: boolean | string | null) => void;
}) {
  const { options } = request;
  const titleId = useId();
  const messageId = useId();
  const inputId = useId();
  const [value, setValue] = useState("");
  const [problem, setProblem] = useState("");
  const confirmRef = useRef<HTMLButtonElement>(null);
  const inputRef = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const restoreFocus = useRef<Element | null>(null);

  const ask = request.kind === "ask" ? request.options : null;
  const cancel = () => onFinish(request.kind === "confirm" ? false : null);

  useEffect(() => {
    restoreFocus.current = document.activeElement;

    // A dangerous action starts on Cancel, so pressing Enter by habit
    // does not delete anything.
    if (ask) {
      inputRef.current?.focus();
    } else if (!options.danger) {
      confirmRef.current?.focus();
    } else {
      boxRef.current?.querySelector<HTMLButtonElement>(".dialog-cancel")?.focus();
    }

    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    return () => {
      document.body.style.overflow = previousOverflow;
      (restoreFocus.current as HTMLElement | null)?.focus?.();
    };
  }, [ask, options.danger]);

  function onKeyDown(event: React.KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Escape") {
      event.preventDefault();
      cancel();
      return;
    }

    // Keep keyboard focus inside the dialog while it is open.
    if (event.key === "Tab" && boxRef.current) {
      const focusable = boxRef.current.querySelectorAll<HTMLElement>(
        "button, input, textarea, [tabindex]:not([tabindex='-1'])",
      );
      const first = focusable[0];
      const last = focusable[focusable.length - 1];

      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();

    if (!ask) {
      onFinish(true);
      return;
    }

    const answer = ask.inputType === "password" ? value : value.trim();

    if ((ask.required ?? true) && !answer) {
      setProblem(`Enter ${ask.label.toLowerCase()} to continue.`);
      inputRef.current?.focus();
      return;
    }

    onFinish(answer);
  }

  const Icon = ask?.inputType === "password" ? KeyRound : options.danger ? AlertTriangle : HelpCircle;

  return (
    <>
      <div className="ev-overlay dialog-overlay" onClick={cancel} aria-hidden="true" />
      <div
        ref={boxRef}
        className={`ui-modal seer-dialog${options.danger ? " seer-dialog-danger" : ""}`}
        role={options.danger ? "alertdialog" : "dialog"}
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={options.message ? messageId : undefined}
        onKeyDown={onKeyDown}
      >
        <form onSubmit={submit}>
          <div className="seer-dialog-head">
            <span className="seer-dialog-icon" aria-hidden="true">
              <Icon size={18} />
            </span>
            <h3 id={titleId}>{options.title}</h3>
            <button type="button" className="icon-button seer-dialog-close" onClick={cancel} aria-label="Close">
              <X size={16} />
            </button>
          </div>

          <div className="ui-modal-body seer-dialog-body">
            {options.message && (
              <div id={messageId} className="seer-dialog-message">
                {options.message}
              </div>
            )}

            {ask && (
              <>
                <label htmlFor={inputId}>{ask.label}</label>
                {ask.multiline ? (
                  <textarea
                    id={inputId}
                    ref={inputRef}
                    className="ui-input"
                    rows={3}
                    value={value}
                    placeholder={ask.placeholder}
                    maxLength={1000}
                    onChange={(event) => {
                      setValue(event.target.value);
                      setProblem("");
                    }}
                  />
                ) : (
                  <input
                    id={inputId}
                    ref={inputRef}
                    className="ui-input"
                    type={ask.inputType ?? "text"}
                    value={value}
                    placeholder={ask.placeholder}
                    autoComplete={ask.inputType === "password" ? "current-password" : "off"}
                    onChange={(event) => {
                      setValue(event.target.value);
                      setProblem("");
                    }}
                  />
                )}
                {problem && <p className="seer-dialog-problem">{problem}</p>}
              </>
            )}
          </div>

          <div className="ui-modal-footer">
            <button type="button" className="secondary-button dialog-cancel" onClick={cancel}>
              {options.cancelLabel ?? "Cancel"}
            </button>
            <button
              ref={confirmRef}
              type="submit"
              className={options.danger ? "primary-button seer-dialog-danger-button" : "primary-button"}
            >
              {options.confirmLabel ?? "Continue"}
            </button>
          </div>
        </form>
      </div>
    </>
  );
}
