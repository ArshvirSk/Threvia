import React, { useEffect, useState } from 'react';
import {
  BarChart, Bar, LineChart, Line, XAxis, YAxis, CartesianGrid,
  Tooltip, Legend, ResponsiveContainer,
} from 'recharts';
import { Activity, Boxes, Clock3, Filter, Sigma, Timer } from 'lucide-react';

const API_BASE = 'http://localhost:5001';

const num = (value, digits = 3) => (value == null ? '—' : Number(value).toFixed(digits));

const EmptyBlock = ({ label, command }) => (
  <div className="risk-empty">
    <p>{label} benchmark has not run yet.</p>
    <code>{command}</code>
  </div>
);

const Benchmarks = () => {
  const [data, setData] = useState(null);
  const [evalData, setEvalData] = useState(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/benchmarks`)
      .then((res) => res.json())
      .then(setData)
      .catch(() => setData({ available: false, results: {} }));
    fetch(`${API_BASE}/api/eval`)
      .then((res) => res.json())
      .then(setEvalData)
      .catch(() => setEvalData({ available: false, results: {} }));
  }, []);

  const results = data?.results || {};
  const bloom = results.bloom;
  const fm = results.fm;
  const dgim = results.dgim;
  const scalability = results.scalability;
  const streaming = results.streaming;
  const machine = bloom?.meta?.machine || fm?.meta?.machine || dgim?.meta?.machine;

  const bloomChart = (bloom?.configurations || [])
    .filter((row) => row.config === 'optimal' && row.target_fp_prob === 0.01)
    .map((row) => ({ name: `${row.n_inserted.toLocaleString()} items`, theoretical: row.theoretical_fpr, empirical: row.empirical_fpr }));

  const fmChart = (fm?.results || [])
    .filter((row) => row.window_minutes === 5)
    .map((row) => ({
      name: `${row.num_hashes} hashes`,
      mean: row.mean_estimator.mean_relative_error,
      median: row.median_of_means_estimator.mean_relative_error,
    }));

  const dgimChart = (dgim?.results || []).map((row) => ({
    name: `${row.window_size_events}`,
    error: row.mean_relative_error,
  }));

  const fmSynthetic = (fm?.synthetic?.results || []).map((row) => ({
    distinct_items: row.distinct_items,
    mean_error: row.mean_relative_error,
    median_error: row.median_of_hashes_relative_error,
  }));

  const lead = evalData?.results?.lead_time;

  const sizes = [...new Set((scalability?.results || []).map((row) => row.rows))].sort((a, b) => a - b);
  const scalabilityChart = sizes.map((rows) => {
    const atSize = (scalability.results || []).filter((row) => row.rows === rows);
    return {
      rows,
      pandas: atSize.find((row) => row.engine === 'pandas')?.seconds,
      hadoop: atSize.find((row) => row.engine === 'hadoop-streaming')?.seconds,
      spark: atSize.find((row) => row.engine === 'pyspark')?.seconds,
    };
  });

  return (
    <div className="page">
      <header className="page-header">
        <h2>Benchmarks</h2>
        <p>
          Every number on this page is read from <code>artifacts/benchmarks/*.json</code>,
          produced by <code>python -m benchmarks.run_all</code>. No benchmark value is hard-coded.
        </p>
      </header>

      {!data ? (
        <p className="risk-empty">Loading benchmark artifacts…</p>
      ) : !data.available ? (
        <div className="glass-panel">
          <EmptyBlock label="Benchmark" command="python -m benchmarks.run_all" />
        </div>
      ) : (
        <>
          <div className="glass-panel benchmarks-toolbar">
            <div>
              <strong>Last run:</strong> {new Date(data.generated_at).toLocaleString()}
            </div>
            {machine && (
              <p className="benchmark-note">
                {machine.cpu_cores} CPU cores · {machine.ram_gb ?? '?'} GB RAM · {machine.platform}
              </p>
            )}
          </div>

          <div className="glass-panel benchmark-panel-wide">
            <div className="panel-header"><Clock3 size={22} /> Early-warning lead time</div>
            {!lead ? (
              <p className="source-note">Run `python -m evaluation.run_all` to produce the lead-time artifact.</p>
            ) : (
              <>
                <div className="insight-stats">
                  <div><span>Median lead time</span><strong>{lead.summary.median_lead_minutes ?? '—'} min</strong><small>{lead.summary.median_lead_windows ?? '—'} windows</small></div>
                  <div><span>Hosts warned</span><strong>{lead.summary.detected_before_attack}/{lead.summary.attacked_hosts}</strong><small>Friday test</small></div>
                  <div><span>Threshold</span><strong>{lead.threshold}</strong><small>{lead.threshold_source}</small></div>
                  <div><span>Test false alarms</span><strong>{lead.test_false_alarm_rate == null ? '—' : `${(lead.test_false_alarm_rate * 100).toFixed(1)}%`}</strong><small>target {(lead.target_false_alarm_rate * 100).toFixed(0)}%</small></div>
                </div>
                <p className="benchmark-note">
                  {lead.definition} Undetected hosts stay in the denominator: {lead.summary.undetected} of {lead.summary.attacked_hosts}.
                </p>
              </>
            )}
          </div>

          <div className="dashboard-grid">
            <div className="glass-panel benchmark-panel">
              <div className="panel-header"><Filter size={22} /> Bloom filter: false positives</div>
              {!bloom ? (
                <EmptyBlock label="Bloom" command="python -m benchmarks.bloom_bench" />
              ) : (
                <>
                  <p className="benchmark-note">
                    {bloom.configurations.length} configurations, {bloom.configurations[0].negative_queries.toLocaleString()} held-out
                    negatives each. {bloom.configurations.reduce((sum, row) => sum + row.false_negatives, 0)} false negatives
                    across all rows (a Bloom filter must never miss a member). Chart shows the 1% target rows.
                  </p>
                  <ResponsiveContainer width="100%" height={230}>
                    <LineChart data={bloomChart} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                      <XAxis dataKey="name" tick={{ fontSize: 10 }} />
                      <YAxis tick={{ fontSize: 10 }} tickFormatter={(v) => `${(v * 100).toFixed(2)}%`} />
                      <Tooltip formatter={(v) => `${(v * 100).toFixed(3)}%`} />
                      <Legend />
                      <Line type="monotone" dataKey="theoretical" stroke="#0284c7" strokeWidth={2} dot={false} name="theoretical (1-e^-kn/m)^k" />
                      <Line type="monotone" dataKey="empirical" stroke="#e11d48" strokeWidth={2} dot={false} name="measured" />
                    </LineChart>
                  </ResponsiveContainer>
                  <table className="benchmark-table">
                    <thead>
                      <tr><th>m bits</th><th>k</th><th>theoretical</th><th>measured</th><th>FP</th><th>FN</th><th>occupancy</th></tr>
                    </thead>
                    <tbody>
                      {bloom.configurations.map((row, index) => (
                        <tr key={index}>
                          <td className="num">{row.m_bits.toLocaleString()}</td>
                          <td className="num">{row.k_hashes}</td>
                          <td className="num">{(row.theoretical_fpr * 100).toFixed(3)}%</td>
                          <td className="num">{(row.empirical_fpr * 100).toFixed(3)}%</td>
                          <td className="num">{row.false_positives}</td>
                          <td className="num">{row.false_negatives}</td>
                          <td className="num">{(row.bit_occupancy * 100).toFixed(1)}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              )}
            </div>

            <div className="glass-panel benchmark-panel">
              <div className="panel-header"><Sigma size={22} /> Flajolet-Martin: distinct count error</div>
              {!fm ? (
                <EmptyBlock label="FM" command="python -m benchmarks.fm_bench" />
              ) : (
                <>
                  <p className="benchmark-note">
                    Relative error per 5-minute window (lower is better). FM is built for millions of
                    distinct items; these windows hold tens, so the error is large and reported as measured.
                  </p>
                  <ResponsiveContainer width="100%" height={230}>
                    <BarChart data={fmChart} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" vertical={false} />
                      <XAxis dataKey="name" tick={{ fontSize: 10 }} />
                      <YAxis tick={{ fontSize: 10 }} tickFormatter={(v) => `${(v * 100).toFixed(0)}%`} />
                      <Tooltip formatter={(v) => `${(v * 100).toFixed(1)}%`} />
                      <Legend />
                      <Bar dataKey="mean" fill="#0284c7" name="2^(mean R)/phi" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="median" fill="#9333ea" name="median-of-means" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                  <table className="benchmark-table">
                    <thead>
                      <tr><th>window</th><th>hashes</th><th>mean err</th><th>p95 err</th><th>median-of-means</th></tr>
                    </thead>
                    <tbody>
                      {fm.results.map((row, index) => (
                        <tr key={index}>
                          <td className="num">{row.window_minutes}m</td>
                          <td className="num">{row.num_hashes}</td>
                          <td className="num">{num(row.mean_estimator.mean_relative_error)}</td>
                          <td className="num">{num(row.mean_estimator.p95_relative_error)}</td>
                          <td className="num">{num(row.median_of_means_estimator.mean_relative_error)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {fmSynthetic.length > 0 && (
                    <>
                      <h4 className="benchmark-subhead">Synthetic large-cardinality stream</h4>
                      <ResponsiveContainer width="100%" height={200}>
                        <LineChart data={fmSynthetic} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                          <XAxis dataKey="distinct_items" type="number" scale="log" domain={['dataMin', 'dataMax']} tick={{ fontSize: 10 }} tickFormatter={(v) => `${(v / 1e6).toFixed(v >= 1e6 ? 1 : 2)}M`} />
                          <YAxis tick={{ fontSize: 10 }} tickFormatter={(v) => `${(v * 100).toFixed(1)}%`} />
                          <Tooltip formatter={(v) => `${(Number(v) * 100).toFixed(2)}%`} labelFormatter={(v) => `${Number(v).toLocaleString()} distinct items`} />
                          <Legend />
                          <Line type="monotone" dataKey="mean_error" stroke="#0284c7" strokeWidth={2} name="2^(mean R) error" dot />
                          <Line type="monotone" dataKey="median_error" stroke="#9333ea" strokeWidth={2} name="median-of-hashes error" dot />
                        </LineChart>
                      </ResponsiveContainer>
                      <p className="benchmark-note">
                        The real-data bars above stay as measured; this synthetic curve is the scale FM is designed for.
                        The median-of-hashes estimator is shown because one unlucky register dominates the arithmetic mean.
                      </p>
                    </>
                  )}
                </>
              )}
            </div>

            <div className="glass-panel benchmark-panel">
              <div className="panel-header"><Timer size={22} /> DGIM: sliding-window count</div>
              {!dgim ? (
                <EmptyBlock label="DGIM" command="python -m benchmarks.dgim_bench" />
              ) : (
                <>
                  <p className="benchmark-note">
                    {dgim.stream_events.toLocaleString()} real events ({dgim.attack_events.toLocaleString()} attack).
                    Bound violations are counted, not hidden.
                  </p>
                  <ResponsiveContainer width="100%" height={230}>
                    <LineChart data={dgimChart} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                      <XAxis dataKey="name" tick={{ fontSize: 10 }} label={{ value: 'window (events)', fontSize: 10, position: 'insideBottom', offset: -4 }} />
                      <YAxis tick={{ fontSize: 10 }} tickFormatter={(v) => `${(v * 100).toFixed(0)}%`} />
                      <Tooltip formatter={(v) => `${(v * 100).toFixed(1)}%`} />
                      <Line type="monotone" dataKey="error" stroke="#d97706" strokeWidth={2} name="mean relative error" />
                    </LineChart>
                  </ResponsiveContainer>
                  <table className="benchmark-table">
                    <thead>
                      <tr><th>window</th><th>mean err</th><th>max err</th><th>violations</th><th>avg buckets</th><th>max buckets</th></tr>
                    </thead>
                    <tbody>
                      {dgim.results.map((row) => (
                        <tr key={row.window_size_events}>
                          <td className="num">{row.window_size_events}</td>
                          <td className="num">{num(row.mean_relative_error)}</td>
                          <td className="num">{num(row.max_relative_error)}</td>
                          <td className="num">{row.bound_violations}</td>
                          <td className="num">{row.avg_buckets}</td>
                          <td className="num">{row.max_buckets}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              )}
            </div>

            <div className="glass-panel benchmark-panel">
              <div className="panel-header"><Activity size={22} /> Streaming replay latency</div>
              {!streaming ? (
                <EmptyBlock label="Streaming" command="python -m benchmarks.streaming_bench" />
              ) : (
                <>
                  <div className="insight-stats">
                    <div><span>Throughput</span><strong>{streaming.throughput_events_per_sec.toLocaleString()}/s</strong></div>
                    <div><span>p50 / p95</span><strong>{streaming.per_event_latency_ms.p50} / {streaming.per_event_latency_ms.p95} ms</strong></div>
                    <div><span>Alerts</span><strong>{streaming.alerts}</strong></div>
                  </div>
                  <p className="benchmark-note">
                    {streaming.events.toLocaleString()} events replayed through {streaming.path}.
                    File replay has no network transport, so this is algorithmic path latency only.
                    FM estimated {streaming.fm_distinct_attackers_estimate} distinct attackers vs {streaming.distinct_attackers} observed.
                  </p>
                </>
              )}
            </div>

            <div className="glass-panel benchmark-panel-wide">
              <div className="panel-header"><Boxes size={22} /> Runtime: pandas vs Hadoop Streaming vs PySpark</div>
              {!scalability ? (
                <EmptyBlock label="Scalability" command="python -m benchmarks.scalability_bench" />
              ) : (
                <>
                  <p className="benchmark-note">
                    Same per-IP aggregation, {scalability.validation.consistent_across_engines ? 'validated identical across all three engines' : 'ENGINE OUTPUTS DIFFER'}.
                    {scalability.method?.scaling ? ` ${scalability.method.scaling}.` : ''} Timings exclude input parsing for pandas/Spark; Hadoop includes parse+map because that is the job.
                    {scalability.conclusion?.spark_never_overtakes_pandas ? ` ${scalability.conclusion.note}` : ''}
                  </p>
                  <ResponsiveContainer width="100%" height={260}>
                    <LineChart data={scalabilityChart} margin={{ top: 10, right: 16, left: -8, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                      <XAxis dataKey="rows" tick={{ fontSize: 10 }} tickFormatter={(v) => (v >= 1e6 ? `${(v / 1e6).toFixed(1)}M` : `${(v / 1000).toFixed(0)}k`)} />
                      <YAxis tick={{ fontSize: 10 }} tickFormatter={(v) => `${v}s`} />
                      <Tooltip formatter={(v) => `${Number(v).toFixed(4)} s`} labelFormatter={(v) => `${Number(v).toLocaleString()} rows`} />
                      <Legend />
                      <Line type="monotone" dataKey="pandas" stroke="#0284c7" strokeWidth={2} name="pandas" />
                      <Line type="monotone" dataKey="hadoop" stroke="#d97706" strokeWidth={2} name="Hadoop Streaming" />
                      <Line type="monotone" dataKey="spark" stroke="#9333ea" strokeWidth={2} name="PySpark" />
                    </LineChart>
                  </ResponsiveContainer>
                  <div className="benchmark-tables">
                    <table className="benchmark-table">
                      <thead><tr><th>engine</th><th>rows</th><th>seconds</th></tr></thead>
                      <tbody>
                        {scalability.results.map((row, index) => (
                          <tr key={index}>
                            <td>{row.engine}</td>
                            <td className="num">{row.rows.toLocaleString()}</td>
                            <td className="num">{row.seconds}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {scalability.partition_effect?.meaningful && (
                      <table className="benchmark-table">
                        <thead><tr><th>Spark partitions</th><th>seconds</th></tr></thead>
                        <tbody>
                          {(scalability.spark_partitions || []).map((row) => (
                            <tr key={row.partitions}>
                              <td className="num">{row.partitions}</td>
                              <td className="num">{row.seconds}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                    {scalability.partition_effect?.meaningful && (
                      <p className="source-note">
                        Partition spread {num((scalability.partition_effect.relative_spread || 0) * 100, 1)}%
                        of the fastest run, so the table is shown; most of the gain comes from 1 → 4
                        partitions and the absolute saving is small on one node.
                      </p>
                    )}
                  </div>
                </>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};

export default Benchmarks;
