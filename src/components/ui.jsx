import { useEffect, useId, useRef, useState } from "react";
import { Check, Copy, LoaderCircle } from "lucide-react";

export function Button({ variant = "primary", busy = false, icon: Icon, children, className = "", ...props }) {
  return (
    <button type="button" {...props} className={`button button-${variant} ${className}`} disabled={props.disabled || busy} aria-busy={busy || undefined}>
      {busy ? <LoaderCircle size={17} className="spin" aria-hidden="true" /> : Icon && <Icon size={17} strokeWidth={1.9} aria-hidden="true" />}
      {children}
    </button>
  );
}

export function Field({ label, hint, error, children }) {
  const id = useId();
  const note = error || hint;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({ id, "aria-describedby": note ? `${id}-note` : undefined, "aria-invalid": error ? true : undefined })}
      {note && (
        <p id={`${id}-note`} className={error ? "field-note is-error" : "field-note"} role={error ? "alert" : undefined}>
          {note}
        </p>
      )}
    </div>
  );
}

// A row of choices where exactly one is on. Real radio buttons, so the keyboard works as expected.
export function Choice({ label, options, value, onChange, hideLabel = false }) {
  const name = useId();
  return (
    <fieldset className="choice">
      <legend className={hideLabel ? "sr-only" : undefined}>{label}</legend>
      <div className="choice-row">
        {options.map((option) => (
          <label key={option.value} className={option.value === value ? "is-on" : undefined}>
            <input type="radio" name={name} value={option.value} checked={option.value === value} onChange={() => onChange(option.value)} />
            {option.label}
            {option.count !== undefined && <span className="count">{option.count}</span>}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function CopyButton({ text, label = "Copy", variant = "quiet" }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return undefined;
    const timer = window.setTimeout(() => setCopied(false), 1800);
    return () => window.clearTimeout(timer);
  }, [copied]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      window.prompt("Copy this text:", text);
    }
  };
  return (
    <Button variant={variant} icon={copied ? Check : Copy} onClick={copy}>
      <span aria-live="polite">{copied ? "Copied" : label}</span>
    </Button>
  );
}

export function Empty({ title, children, action }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function Confirm({ open, title, children, confirmLabel, onConfirm, onClose, busy }) {
  const dialog = useRef(null);
  useEffect(() => {
    const element = dialog.current;
    if (open && !element.open) element.showModal();
    if (!open && element.open) element.close();
  }, [open]);
  return (
    <dialog ref={dialog} className="dialog" onClose={onClose} onClick={(event) => event.target === dialog.current && onClose()}>
      <div className="dialog-body">
        <h2>{title}</h2>
        <p>{children}</p>
        <div className="actions">
          <Button variant="danger" onClick={onConfirm} busy={busy}>
            {confirmLabel}
          </Button>
          <Button variant="quiet" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </div>
    </dialog>
  );
}

export function TableFrame({ label, children }) {
  return (
    <div className="table-frame" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}
