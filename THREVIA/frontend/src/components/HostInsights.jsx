import React from 'react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Activity, GitBranch, Link2, Sparkles } from 'lucide-react';

const FEATURE_LABELS = {
  prev_attack_flows: 'Recent attack involvement',
  prev_attack_classes: 'Recent attack variety',
  community_attack_frac: 'Community attack share',
  infection_exposure: 'Exposed to flagged peers',
  cluster_distance: 'Distance from cluster centroid',
  cluster_is_high_risk: 'High-risk cluster member',
  cluster: 'Cluster membership',
  flows_total: 'Traffic volume',
  flows_sent: 'Flows sent',
  flows_recv: 'Flows received',
  pagerank: 'Graph influence (PageRank)',
  betweenness: 'Betweenness centrality',
  dgim_count: 'Recent activity (DGIM)',
  dgim_trend: 'Activity trend',
  fm_distinct_peers: 'Distinct peers (FM)',
  hops_to_known_bad: 'Hops to known-bad host',
  known_bad: 'Known-bad list hit',
  community_size: 'Community size',
  out_degree: 'Out-degree',
  in_degree: 'In-degree',
  avg_duration: 'Mean flow duration',
  unique_ports: 'Distinct ports',
  peer_count: 'Distinct peers',
};

const label = (feature) => FEATURE_LABELS[feature] || feature;

const shortTime = (value) => {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
};

const HostInsights = ({ result }) => {
  const risk = result?.risk;
  const pagerank = result?.pagerank;
  const contacts = result?.known_bad_contacts;
  const explanation = result?.explanation;

  if (!risk?.available) {
    return (
      <div className="insight-panel">
        <div className="panel-header"><Activity size={22} /> Learned risk</div>
        <div className="risk-empty">
          <p>{risk?.reason || 'Risk scores are unavailable for this host.'}</p>
          <code>python -m risk.train</code>
        </div>
      </div>
    );
  }

  const latest = risk.latest;
  const history = risk.history || [];
  const shapRows = explanation?.explanation?.contributions || [];
  const fallbackRows = latest?.indicators || [];
  const maxShap = Math.max(1e-6, ...shapRows.map((item) => Math.abs(item.shap)));
  const maxFallback = Math.max(1e-6, ...fallbackRows.map((item) => Math.abs(item.contribution)));

  return (
    <div className="insight-panel">
      <div className="panel-header">
        <Activity size={22} />
        Learned risk
        {risk.split && (
          <span className="panel-hint">
            {risk.split} split
            {risk.generated_at ? ` · artifact ${new Date(risk.generated_at).toLocaleDateString()}` : ''}
          </span>
        )}
      </div>

      {!latest ? (
        <p className="risk-empty">This host has no scored windows (it may only appear outside the modelled period).</p>
      ) : (
        <>
          <div className="insight-stats">
            <div>
              <span>Latest risk</span>
              <strong className={latest.risk >= 60 ? 'text-danger' : latest.risk >= 30 ? 'text-warning' : ''}>
                {latest.risk.toFixed(1)}%
              </strong>
            </div>
            <div>
              <span>Peak risk</span>
              <strong>{Number(risk.peak_risk).toFixed(1)}%</strong>
            </div>
            <div>
              <span>Current stage (rule-derived)</span>
              <strong>{latest.state}</strong>
            </div>
            <div>
              <span>Ground truth next window</span>
              <strong className={latest.label_next === 1 ? 'text-danger' : ''}>
                {latest.label_next === 1 ? 'attacked' : 'clean'}
              </strong>
            </div>
          </div>

          {history.length > 1 && (
            <div className="risk-timeline">
              <ResponsiveContainer width="100%" height={220}>
                <LineChart data={history} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                  <XAxis
                    dataKey="window_start"
                    tickFormatter={shortTime}
                    stroke="var(--text-secondary)"
                    tick={{ fill: 'var(--text-secondary)', fontSize: 10 }}
                    minTickGap={40}
                  />
                  <YAxis domain={[0, 100]} stroke="var(--text-secondary)" tick={{ fill: 'var(--text-secondary)', fontSize: 10 }} />
                  <Tooltip
                    labelFormatter={shortTime}
                    formatter={(value) => [`${Number(value).toFixed(1)}%`, 'risk']}
                    contentStyle={{ backgroundColor: 'var(--panel-bg-solid)', border: '1px solid var(--panel-border)', borderRadius: '8px' }}
                  />
                  <Line type="monotone" dataKey="risk" stroke="#e11d48" strokeWidth={2} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}

          <div className="insight-grid">
            <div className="insight-block">
              <h4><Sparkles size={15} /> Why the latest window scored {latest.risk.toFixed(1)}%</h4>
              {explanation?.available && shapRows.length > 0 ? (
                <>
                  {shapRows.slice(0, 5).map((item) => (
                    <div key={item.feature} className="contribution-row">
                      <span className="contribution-label">{label(item.feature)}</span>
                      <div className="contribution-track">
                        <div
                          className={`contribution-fill ${item.shap >= 0 ? 'positive' : 'negative'}`}
                          style={{ width: `${(Math.abs(item.shap) / maxShap) * 100}%` }}
                        />
                      </div>
                      <span className="contribution-value">{Number(item.shap).toFixed(3)}</span>
                    </div>
                  ))}
                  <p className="source-note">
                    SHAP ({explanation.method}) for the window starting {shortTime(explanation.explanation.window_start)}.
                    Positive values push the risk up; negative values push it down.
                  </p>
                </>
              ) : fallbackRows.length > 0 ? (
                <>
                  {fallbackRows.map((indicator) => (
                    <div key={indicator.feature} className="contribution-row">
                      <span className="contribution-label">{label(indicator.feature)}</span>
                      <div className="contribution-track">
                        <div
                          className={`contribution-fill ${indicator.contribution >= 0 ? 'positive' : 'negative'}`}
                          style={{ width: `${(Math.abs(indicator.contribution) / maxFallback) * 100}%` }}
                        />
                      </div>
                      <span className="contribution-value">{indicator.contribution.toFixed(3)}</span>
                    </div>
                  ))}
                  <p className="source-note">
                    SHAP artifact unavailable; showing Random-Forest importance × standardised feature value instead.
                  </p>
                </>
              ) : (
                <p className="source-note">No explanation data for this window.</p>
              )}
            </div>

            <div className="insight-block">
              <h4><GitBranch size={15} /> Graph position</h4>
              {!pagerank?.available ? (
                <p className="source-note">{pagerank?.reason || 'PageRank artifact missing.'}</p>
              ) : pagerank.rank ? (
                <p className="insight-text">
                  PageRank rank <strong>#{pagerank.rank}</strong> of {pagerank.total_hosts}
                  ({pagerank.percentile}th percentile influence).
                  Score: <span className="mono">{Number(pagerank.score).toExponential(3)}</span>
                </p>
              ) : (
                <p className="source-note">This host is not in the PageRank graph.</p>
              )}

              <h4 style={{ marginTop: '1rem' }}><Link2 size={15} /> Known-bad contacts (MapReduce join)</h4>
              {!contacts?.available ? (
                <p className="source-note">{contacts?.reason || 'Join artifact missing.'}</p>
              ) : contacts.contacts.length === 0 ? (
                <p className="source-note">No flows to threat-intel IPs for this host.</p>
              ) : (
                <table className="mini-table">
                  <thead>
                    <tr><th>Peer</th><th>Port</th><th>Type</th><th>Last seen</th></tr>
                  </thead>
                  <tbody>
                    {contacts.contacts.slice(0, 5).map((contact, index) => {
                      const peer = contact.src_ip === result.ip ? contact.dst_ip : contact.src_ip;
                      return (
                        <tr key={index}>
                          <td className="mono">{peer}</td>
                          <td>{contact.dst_port}</td>
                          <td className={contact.attack_type !== 'BENIGN' ? 'cell-attack' : ''}>{contact.attack_type}</td>
                          <td>{shortTime(contact.last_seen || contact.first_seen || contact.timestamp)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};

export default HostInsights;
