import React from 'react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell } from 'recharts';
import { PieChart as PieChartIcon } from 'lucide-react';

const AttackDistChart = ({ data }) => {
  if (!data) return null;
  
  // Transform dict { BENIGN: 12750, DoS: 750 } to array of objects
  const chartData = Object.keys(data).map(key => ({
    name: key,
    count: data[key]
  }));

  const colors = {
    'BENIGN': 'var(--accent-success)',
    'DoS': 'var(--accent-danger)',
    'PortScan': 'var(--accent-warning)',
    'Botnet': '#a855f7' // Purple
  };

  return (
    <div className="glass-panel attack-dist-container">
      <div className="panel-header">
        <PieChartIcon size={24} />
        Attack Distribution
      </div>
      <div style={{ height: '300px', width: '100%' }}>
        <ResponsiveContainer>
          <BarChart data={chartData} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
            <XAxis dataKey="name" stroke="var(--text-secondary)" tick={{ fill: 'var(--text-secondary)', fontSize: 12 }} />
            <YAxis stroke="var(--text-secondary)" tick={{ fill: 'var(--text-secondary)', fontSize: 12 }} />
            <Tooltip 
              contentStyle={{ backgroundColor: 'var(--panel-bg-solid)', border: '1px solid var(--panel-border)', borderRadius: '8px', color: 'var(--text-primary)' }}
              cursor={{ fill: 'rgba(255,255,255,0.05)' }}
            />
            <Bar dataKey="count" radius={[4, 4, 0, 0]}>
              {chartData.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={colors[entry.name] || 'var(--accent-primary)'} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
};

export default AttackDistChart;
