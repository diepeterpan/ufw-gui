import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";

interface StatsChartProps {
  data: { hour: string; count: number }[];
}

function StatsChart({ data }: StatsChartProps) {
  const counts = data.map((d) => Number(d.count) || 0);
  const min = counts.length ? Math.min(...counts) : 0;
  const max = counts.length ? Math.max(...counts) : 0;
  const avg = counts.length ? (counts.reduce((a, b) => a + b, 0) / counts.length).toFixed(1) : "0.0";

  return (
    <section className="glass-card" style={{ marginTop: "-10px" }}>
      <div className="ufw-status-row" style={{ marginBottom: "8px" }}>
        <h2 style={{ margin: 0 }}>Blocked Traffic (Last 24h)</h2>
        <span style={{ fontSize: "0.85em", color: "var(--text-muted)" }}>
          Min: <strong>{min}</strong> &nbsp;|&nbsp; Max: <strong>{max}</strong> &nbsp;|&nbsp; Avg:{" "}
          <strong>{avg}</strong>
        </span>
      </div>
      <div style={{ height: "150px", marginTop: "10px" }}>
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data}>
            <XAxis dataKey="hour" stroke="#64748b" />
            <YAxis stroke="#64748b" />
            <Tooltip />
            <Line type="monotone" dataKey="count" stroke="#2563eb" strokeWidth={3} />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}

export default StatsChart;
