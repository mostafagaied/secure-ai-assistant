import { useCallback, useEffect, useState } from "react";
import { api, type AuditRow, type PendingAction } from "../api";

const BADGE: Record<string, string> = {
  ALLOW: "bg-emerald-500/20 text-emerald-300",
  BLOCK: "bg-red-500/20 text-red-300",
  PENDING: "bg-amber-500/20 text-amber-300",
  APPROVED: "bg-emerald-500/20 text-emerald-300",
  REJECTED: "bg-red-500/20 text-red-300",
  pending: "bg-amber-500/20 text-amber-300",
  approved: "bg-emerald-500/20 text-emerald-300",
  rejected: "bg-red-500/20 text-red-300",
  failed: "bg-red-500/20 text-red-300",
};

function Badge({ value }: { value: string | null }) {
  if (!value) return null;
  return (
    <span
      className={`rounded-md px-2 py-0.5 text-xs font-medium ${BADGE[value] ?? "bg-white/10"}`}
    >
      {value}
    </span>
  );
}

function describe(a: PendingAction): string {
  const x = a.args as Record<string, string | number | null>;
  if (a.tool === "update_schedule")
    return `Change the room of ${x.course}: ${x.old_room ?? "?"} → ${x.new_room}`;
  if (a.tool === "update_grade")
    return `Set ${x.student_name}'s grade in ${x.course} to ${x.new_grade}`;
  return JSON.stringify(a.args);
}

export default function Admin() {
  const [tab, setTab] = useState<"approvals" | "audit">("approvals");
  const [requests, setRequests] = useState<PendingAction[]>([]);
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [message, setMessage] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [r, a] = await Promise.all([api.approvals(), api.audit()]);
      setRequests(r);
      setRows(a);
    } catch (err) {
      setMessage(
        err instanceof Error ? err.message : "Could not load the data",
      );
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 5000); // live view for the demo
    return () => clearInterval(timer);
  }, [refresh]);

  async function decide(id: number, action: "approve" | "reject") {
    try {
      const res = await api.decide(id, action);
      setMessage(`Request #${id}: ${res.result}`);
    } catch (err) {
      setMessage(
        `Request #${id}: ${err instanceof Error ? err.message : "failed"}`,
      ); // e.g. already decided
    }
    void refresh();
  }

  const pending = requests.filter((r) => r.status === "pending");

  return (
    <div className="mx-auto h-full max-w-5xl overflow-y-auto p-4">
      <div className="mb-4 flex gap-2">
        {(["approvals", "audit"] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`rounded-xl px-4 py-2 text-sm font-medium ${tab === t ? "bg-indigo-500" : "glass hover:bg-white/10"}`}
          >
            {t === "approvals"
              ? `Approvals (${pending.length} pending)`
              : "Security log"}
          </button>
        ))}
      </div>

      {message && (
        <div className="glass mb-4 rounded-xl px-4 py-2 text-sm text-gray-200">
          {message}
        </div>
      )}

      {tab === "approvals" && (
        <div className="space-y-3">
          {requests.length === 0 && (
            <p className="text-sm text-gray-400">No request yet.</p>
          )}
          {requests.map((r) => (
            <div
              key={r.id}
              className="glass flex items-center justify-between gap-4 rounded-2xl p-4"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="font-semibold">#{r.id}</span>
                  <Badge value={r.status} />
                  <span className="text-xs text-gray-400">
                    {r.requested_by} · {r.created_at}
                  </span>
                </div>
                <p className="text-sm">{describe(r)}</p>
                <p className="text-xs text-gray-400">
                  Why approval: {r.reason}
                </p>
              </div>
              {r.status === "pending" && (
                <div className="flex shrink-0 gap-2">
                  <button
                    onClick={() => void decide(r.id, "approve")}
                    className="rounded-lg bg-emerald-600 px-3 py-1.5 text-sm font-medium hover:bg-emerald-500"
                  >
                    Approve
                  </button>
                  <button
                    onClick={() => void decide(r.id, "reject")}
                    className="rounded-lg bg-red-600 px-3 py-1.5 text-sm font-medium hover:bg-red-500"
                  >
                    Reject
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {tab === "audit" && (
        <div className="glass overflow-x-auto rounded-2xl">
          <table className="w-full text-left text-xs">
            <thead className="text-gray-400">
              <tr>
                {[
                  "Time",
                  "User",
                  "Tool",
                  "Decision",
                  "Risk",
                  "Prompt / detail",
                ].map((h) => (
                  <th key={h} className="px-3 py-2 font-medium">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.id} className="border-t border-white/5 align-top">
                  <td className="whitespace-nowrap px-3 py-2 text-gray-400">
                    {a.created_at}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2">
                    {a.user} <span className="text-gray-500">({a.role})</span>
                  </td>
                  <td className="px-3 py-2">{a.tool}</td>
                  <td className="px-3 py-2">
                    <Badge value={a.decision} />
                  </td>
                  <td className="px-3 py-2">{a.risk_score ?? ""}</td>
                  <td className="max-w-md px-3 py-2 text-gray-300">
                    {a.prompt && (
                      <div className="mb-1 text-gray-100">“{a.prompt}”</div>
                    )}
                    {a.detail}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
