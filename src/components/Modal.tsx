import { useEffect, useId, type ReactNode } from "react";

interface Props {
  title: string;
  children: ReactNode;
  onClose?: () => void;
  width?: number;
}

/** Simple modal dialog. Escape closes it when `onClose` is given. */
export default function Modal({ title, children, onClose, width = 440 }: Props) {
  const titleId = useId();
  useEffect(() => {
    if (!onClose) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="modal-backdrop">
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby={titleId} style={{ width }}>
        <h2 id={titleId}>{title}</h2>
        {children}
      </div>
    </div>
  );
}
