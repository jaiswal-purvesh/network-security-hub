"use client";

import clsx from "clsx";
import { useId, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";

const CONTROL = "min-h-9 w-full rounded-md border border-field bg-surface px-2.5 py-1.5 text-sm placeholder:text-muted disabled:bg-page disabled:text-muted";

type Shared = { label: string; hint?: string; hideLabel?: boolean };

function Field({ id, label, hint, hideLabel, children }: Shared & { id: string; children: ReactNode }) {
  return (
    <div>
      <label htmlFor={id} className={hideLabel ? "sr-only" : "mb-1 block text-sm font-medium"}>{label}</label>
      {children}
      {hint && <p id={`${id}-hint`} className="mt-1 text-sm text-muted">{hint}</p>}
    </div>
  );
}

export function TextField({ label, hint, hideLabel, className, ...rest }: Shared & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <Field id={id} label={label} hint={hint} hideLabel={hideLabel}>
      <input id={id} aria-describedby={hint ? `${id}-hint` : undefined} className={clsx(CONTROL, className)} {...rest} />
    </Field>
  );
}

export function SelectField({ label, hint, hideLabel, className, children, ...rest }: Shared & SelectHTMLAttributes<HTMLSelectElement>) {
  const id = useId();
  return (
    <Field id={id} label={label} hint={hint} hideLabel={hideLabel}>
      <select id={id} aria-describedby={hint ? `${id}-hint` : undefined} className={clsx(CONTROL, className)} {...rest}>{children}</select>
    </Field>
  );
}

export function TextAreaField({ label, hint, hideLabel, className, ...rest }: Shared & TextareaHTMLAttributes<HTMLTextAreaElement>) {
  const id = useId();
  return (
    <Field id={id} label={label} hint={hint} hideLabel={hideLabel}>
      <textarea id={id} aria-describedby={hint ? `${id}-hint` : undefined} spellCheck={false} className={clsx(CONTROL, "font-mono", className)} {...rest} />
    </Field>
  );
}

export function CheckboxField({ label, hint, ...rest }: { label: string; hint?: string } & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <div className="flex gap-2.5">
      <input type="checkbox" id={id} aria-describedby={hint ? `${id}-hint` : undefined} className="mt-0.5 size-4 shrink-0 accent-petrol" {...rest} />
      <div className="text-sm">
        <label htmlFor={id} className="font-medium">{label}</label>
        {hint && <p id={`${id}-hint`} className="text-muted">{hint}</p>}
      </div>
    </div>
  );
}
