import { Area, AreaChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { TrendPoint } from "../types/api";

export default function RiskTrendChart({ data }: { data: TrendPoint[] }) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={data}>
        <defs>
          <linearGradient id="riskAreaFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#0284c7" stopOpacity={0.28} />
            <stop offset="95%" stopColor="#0284c7" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="currentColor" strokeOpacity={0.7} />
        <ReferenceLine y={70} stroke="#ef4444" strokeDasharray="4 4" strokeOpacity={0.35} />
        <ReferenceLine y={40} stroke="#f59e0b" strokeDasharray="4 4" strokeOpacity={0.35} />
        <XAxis
          dataKey={(d) => d.label || d.date}
          tick={{ fontSize: 11, fill: "#71717a" }}
          tickLine={false}
          axisLine={false}
        />
        <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: "#71717a" }} tickLine={false} axisLine={false} width={30} />
        <Tooltip
          content={({ active, payload }) => {
            if (!active || !payload?.length) return null;
            const item = payload[0].payload;
            return (
              <div className="surface-card rounded-lg px-3 py-2 text-xs shadow-lg">
                <div className="font-semibold text-zinc-900 dark:text-zinc-100 font-mono">
                  {item.target || item.label}
                </div>
                <div className="text-zinc-500 mt-0.5">{item.date}</div>
                <div className="font-semibold text-sky-700 dark:text-sky-400 mt-1 tabular-nums">
                  Risk Score: {item.risk_score}/100
                </div>
              </div>
            );
          }}
        />
        <Area
          type="monotone"
          dataKey="risk_score"
          stroke="#0284c7"
          strokeWidth={2}
          fill="url(#riskAreaFill)"
          dot={{ r: 3, fill: "#0284c7", strokeWidth: 0 }}
          activeDot={{ r: 5 }}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
