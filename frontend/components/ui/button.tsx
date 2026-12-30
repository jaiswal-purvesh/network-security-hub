import clsx from "clsx";
import type { ButtonHTMLAttributes } from "react";

type Props = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "quiet" | "danger"; busy?: boolean };

const VARIANTS = {
  primary: "bg-petrol text-white hover:bg-petrol-dark",
  secondary: "border border-field bg-surface text-ink hover:border-petrol hover:text-petrol-dark",
  quiet: "text-petrol hover:bg-petrol-tint",
  danger: "border border-critical bg-surface text-critical hover:bg-critical-tint",
};

export function Button({ variant = "secondary", busy, disabled, className, type = "button", ...rest }: Props) {
  return (
    <button
      type={type} disabled={disabled || busy} aria-busy={busy || undefined}
      className={clsx("inline-flex min-h-9 items-center justify-center gap-2 rounded-md px-3 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-55", VARIANTS[variant], className)}
      {...rest}
    />
  );
}
