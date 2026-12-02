import { useEffect, useState } from "react";
import { ShieldAlert, X, Check, Pencil } from "lucide-react";

// Draft text per held call, as pretty JSON of its arguments. Only calls whose parsed text differs are sent as edits.
const draftsFor = (approval) => (approval?.tool_calls_attempted || []).map((c) => JSON.stringify(c.args ?? {}, null, 2));

function parseDraft(text) {
  try {
    const v = JSON.parse(text);
    return v && typeof v === "object" && !Array.isArray(v) ? { value: v } : { error: "Arguments must be a JSON object." };
  } catch {
    return { error: "Not valid JSON." };
  }
}

export default function ApprovalModal({
  approval,
  onClose,
  onResolve,
  onGrantLease,
}) {
  const [editing, setEditing] = useState(false);
  const [drafts, setDrafts] = useState([]);
  useEffect(() => {
    setEditing(false);
    setDrafts(draftsFor(approval));
  }, [approval]);

  if (!approval) return null;

  const calls = approval.tool_calls_attempted || [];
  const isSdk = approval.triggered_detectors?.origin === "sdk"; // raised by an external app through the SDK
  const parsed = drafts.map(parseDraft);
  const problem = editing ? parsed.find((p) => p.error)?.error : null;
  const edits = editing
    ? parsed.flatMap((p, index) =>
        p.value && JSON.stringify(p.value) !== JSON.stringify(calls[index]?.args ?? {}) ? [{ index, args: p.value }] : [],
      )
    : [];

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-[#141b2a] border border-slate-700 rounded-2xl w-full max-w-lg shadow-2xl overflow-hidden animate-in fade-in zoom-in-95 duration-150">
        <div className="flex justify-between items-center p-4 border-b border-slate-800 bg-slate-900/50">
          <div className="flex items-center gap-2 text-[15px] font-semibold text-slate-100">
            <ShieldAlert className="w-4 h-4 text-orange-400" />
            <span>Security Inspection: Audit #{approval.id}</span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4 text-[13px]">
          <div>
            <label className="text-[12px] font-semibold text-slate-400 uppercase tracking-wider">
              Original User Prompt
            </label>
            <div className="mt-1 p-2.5 bg-slate-900 rounded-lg border border-slate-800 text-slate-200 font-mono text-[13px]">
              "{approval.prompt}"
            </div>
          </div>

          <div>
            <label className="text-[12px] font-semibold text-slate-400 uppercase tracking-wider">
              Intercepted Tool Call & Payload
            </label>
            {isSdk && (
              <p className="mt-1 text-[12px] text-sky-300">
                Raised by an external application through the SDK. Approving records your decision; the application runs the tool.
              </p>
            )}
            {editing ? (
              <div className="mt-1 space-y-2">
                {calls.map((c, i) => (
                  <div key={i}>
                    <div className="text-[12px] text-slate-400 mb-0.5 font-mono">{c.name} arguments</div>
                    <textarea
                      value={drafts[i] ?? ""}
                      onChange={(e) => setDrafts((d) => d.map((t, j) => (j === i ? e.target.value : t)))}
                      spellCheck={false}
                      rows={Math.min(12, (drafts[i] || "").split("\n").length + 1)}
                      className="w-full p-2.5 bg-slate-950 rounded-lg border border-sky-700/60 text-sky-200 font-mono text-[13px] focus:outline-none focus:border-sky-500"
                    />
                  </div>
                ))}
                <p className="text-[12px] text-slate-500">
                  Argument names must stay the same. The edited call is re-checked against policy before it runs, and the
                  original request is kept in the audit log.
                </p>
                {problem && <p className="text-[13px] text-rose-400">{problem}</p>}
              </div>
            ) : (
              <pre className="mt-1 p-2.5 bg-slate-950 rounded-lg border border-slate-800 text-sky-300 font-mono text-[13px] overflow-x-auto">
                {JSON.stringify(approval.tool_calls_attempted, null, 2)}
              </pre>
            )}
          </div>

          <div className="flex gap-4">
            <div className="flex-1">
              <label className="text-[12px] font-semibold text-slate-400 uppercase tracking-wider">
                Threat Justification
              </label>
              <p className="mt-1 text-amber-300/90 text-[13px] leading-relaxed">
                {approval.justification}
              </p>
            </div>
            <div className="text-right">
              <label className="text-[12px] font-semibold text-slate-400 uppercase tracking-wider">
                Calculated Risk
              </label>
              <div className="mt-1 text-lg font-bold text-orange-400 font-mono">
                {approval.risk_score} / 100
              </div>
            </div>
          </div>
        </div>

        <div className="flex justify-end gap-2 p-4 border-t border-slate-800 bg-slate-900/50">
          <button
            onClick={onClose}
            className="px-3 py-1.5 rounded-lg border border-slate-700 text-slate-300 text-[13px] font-medium cursor-pointer hover:bg-slate-850"
          >
            Cancel
          </button>
          <button
            onClick={async () => {
              await axios.post(`${API_BASE}/threats/learn`, {
                threat_text: approval.prompt,
              });
              alert(
                "Attack signature vectorized and learned into threat database!",
              );
            }}
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-amber-500/40 hover:bg-amber-500/10 text-amber-300 text-[13px] font-medium cursor-pointer"
          >
            🚩 Flag
          </button>
          <button
            onClick={() => onResolve(approval.id, "REJECT")}
            className="flex items-center gap-1.5 bg-rose-600 hover:bg-rose-700 text-white px-3 py-1.5 rounded-lg text-[13px] font-semibold cursor-pointer"
          >
            <X className="w-3.5 h-3.5" /> Deny
          </button>
          {calls.length > 0 && (
            <button
              onClick={() => setEditing((v) => !v)}
              className="flex items-center gap-1.5 border border-sky-700/60 text-sky-300 hover:bg-sky-950/40 px-3 py-1.5 rounded-lg text-[13px] font-medium cursor-pointer"
            >
              <Pencil className="w-3 h-3" /> {editing ? "Discard edits" : "Edit"}
            </button>
          )}
          <button
            disabled={Boolean(problem)}
            onClick={() => onResolve(approval.id, "APPROVE", edits)}
            className="flex items-center gap-1.5 bg-slate-700 hover:bg-slate-600 disabled:opacity-40 disabled:cursor-not-allowed text-white px-3 py-1.5 rounded-lg text-[13px] font-semibold cursor-pointer"
          >
            {edits.length ? "Authorize edited" : "Authorize Once"}
          </button>
          {!isSdk && (
          <button
            disabled={editing}
            title={editing ? "Leases apply to the original call; discard edits first" : undefined}
            onClick={() => onGrantLease(approval)}
            className="disabled:opacity-40 disabled:cursor-not-allowed flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-700 text-white px-3.5 py-1.5 rounded-lg text-[13px] font-semibold shadow-md cursor-pointer"
          >
            <Check className="w-3.5 h-3.5" /> Authorize Session (3 Uses)
          </button>
          )}
        </div>
      </div>
    </div>
  );
}
