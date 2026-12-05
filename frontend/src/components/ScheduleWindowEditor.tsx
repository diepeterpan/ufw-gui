export interface ScheduleDraft {
  enabled: boolean;
  scheduleId?: string;
  name: string;
  days: number[];
  start_time: string;
  end_time: string;
  expires_at: string;
}

interface ScheduleWindowEditorProps {
  schedules: any[];
  draft: ScheduleDraft;
  onChange: (next: ScheduleDraft) => void;
}

export default function ScheduleWindowEditor({
  schedules,
  draft,
  onChange,
}: ScheduleWindowEditorProps) {
  return (
    <div
      className="add-form-col"
      style={{
        gap: "10px",
        padding: "12px",
        borderRadius: "8px",
        border: "1px solid var(--card-border)",
      }}
    >
      <h4 style={{ margin: 0, fontSize: "0.95rem" }}>Schedule Window</h4>
      {schedules.length > 0 && (
        <div className="add-form-col">
          <label>Schedule</label>
          <select
            value={draft.scheduleId || "__new__"}
            onChange={(e) => {
              const val = e.target.value;
              if (val === "__new__") {
                onChange({
                  enabled: true,
                  scheduleId: undefined,
                  name: "",
                  days: [0, 1, 2, 3, 4],
                  start_time: "08:00",
                  end_time: "18:00",
                  expires_at: "",
                });
              } else {
                const picked = schedules.find((s: any) => s.id === val);
                onChange({
                  enabled: true,
                  scheduleId: val,
                  name: picked?.name || "",
                  days: Array.isArray(picked?.days) ? picked.days : [0, 1, 2, 3, 4],
                  start_time: picked?.start_time || "08:00",
                  end_time: picked?.end_time || "18:00",
                  expires_at: picked?.expires_at ? String(picked.expires_at).slice(0, 16) : "",
                });
              }
            }}
          >
            {schedules.map((s: any) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.start_time}–{s.end_time})
              </option>
            ))}
            <option value="__new__">+ Create new schedule...</option>
          </select>
        </div>
      )}
      {draft.scheduleId ? (
        <p style={{ margin: 0, fontSize: "0.85em", color: "var(--text-muted)" }}>
          Reusing schedule <strong>{draft.name}</strong> ({draft.start_time}–{draft.end_time}). Edit shared settings in the Schedules tab.
        </p>
      ) : (
        <>
          <div className="add-form-col">
            <label>Schedule Name</label>
            <input
              value={draft.name}
              onChange={(e) => onChange({ ...draft, name: e.target.value })}
              placeholder="e.g. Business Hours"
              maxLength={80}
            />
          </div>
          <div className="add-form-col">
            <label>Days of Week</label>
            <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
              {["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((label, dayIdx) => {
                const active = draft.days.includes(dayIdx);
                return (
                  <button
                    key={label}
                    type="button"
                    className={active ? "btn-primary" : "btn-slate"}
                    style={{ padding: "4px 9px", fontSize: "0.8rem" }}
                    onClick={() => {
                      const nextDays = active
                        ? draft.days.filter((d) => d !== dayIdx)
                        : [...draft.days, dayIdx].sort((a, b) => a - b);
                      onChange({ ...draft, days: nextDays });
                    }}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
            <div className="add-form-col">
              <label>Start Time</label>
              <input
                type="time"
                value={draft.start_time}
                onChange={(e) => onChange({ ...draft, start_time: e.target.value })}
              />
            </div>
            <div className="add-form-col">
              <label>End Time</label>
              <input
                type="time"
                value={draft.end_time}
                onChange={(e) => onChange({ ...draft, end_time: e.target.value })}
              />
            </div>
          </div>
          <div className="add-form-col">
            <label>Expires At (optional)</label>
            <input
              type="datetime-local"
              value={draft.expires_at}
              onChange={(e) => onChange({ ...draft, expires_at: e.target.value })}
            />
          </div>
        </>
      )}
    </div>
  );
}
