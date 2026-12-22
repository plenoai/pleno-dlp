import { useEffect, useState } from 'react';
import { Check, Copy } from 'lucide-react';

const LABELS = { idle: 'コピー', copied: 'コピーしました', failed: 'コピーできませんでした' };

export default function CodeBlock({ code, label }: { code: string; label: string }) {
  const [status, setStatus] = useState<keyof typeof LABELS>('idle');

  useEffect(() => {
    if (status === 'idle') return;
    const timer = setTimeout(() => setStatus('idle'), 2000);
    return () => clearTimeout(timer);
  }, [status]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setStatus('copied');
    } catch {
      setStatus('failed');
    }
  };

  return (
    <div className="overflow-hidden rounded-lg border border-[#eaeaea] dark:border-[#333] bg-[#1a1a1a] text-[#e5e5e5]">
      <div className="flex items-center justify-between gap-4 border-b border-[#333] px-4 py-2 text-xs">
        <span className="text-[#a0a0a0]">{label}</span>
        <button
          type="button"
          onClick={copy}
          aria-label={status === 'idle' ? `${label} をコピー` : undefined}
          className="flex items-center gap-1.5 rounded px-2 py-1 hover:bg-[#333] transition-colors"
        >
          {status === 'copied' ? (
            <Check className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          <span aria-live="polite">{LABELS[status]}</span>
        </button>
      </div>
      <pre tabIndex={0} className="overflow-x-auto [color-scheme:dark] p-4 text-sm leading-relaxed">
        <code>{code}</code>
      </pre>
    </div>
  );
}
