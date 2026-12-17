import { PolarAngleAxis, PolarGrid, Radar, RadarChart, ResponsiveContainer, Tooltip as RechartsTooltip } from "recharts";

interface RadarDatum {
  category: string;
  score: number;
}

export default function PostureRadarChart({ data }: { data: RadarDatum[] }) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <RadarChart data={data}>
        <PolarGrid stroke="#71717a" strokeOpacity={0.25} />
        <PolarAngleAxis dataKey="category" tick={{ fontSize: 11, fill: "#71717a" }} />
        <RechartsTooltip
          content={({ active, payload }) => {
            if (!active || !payload?.length) return null;
            const row = payload[0].payload;
            return (
              <div className="surface-card rounded-lg px-2.5 py-1.5 text-xs shadow-lg">
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">{row.category}: </span>
                <span className="font-mono text-sky-700 dark:text-sky-400">{row.score}/100</span>
              </div>
            );
          }}
        />
        <Radar name="Posture" dataKey="score" stroke="#0284c7" fill="#0284c7" fillOpacity={0.26} />
      </RadarChart>
    </ResponsiveContainer>
  );
}
