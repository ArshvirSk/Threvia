import React from 'react';
import { Bell } from 'lucide-react';

const AlertsFeed = ({ alerts }) => {
  return (
    <div className="glass-panel alerts-container">
      <div className="panel-header" style={{ position: 'sticky', top: '-1.5rem', background: 'var(--panel-bg)', padding: '1.5rem 0', margin: '-1.5rem 0 1.5rem 0', zIndex: 10 }}>
        <Bell size={24} />
        DGIM Anomaly Alerts
      </div>
      
      {(!alerts || alerts.length === 0) ? (
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '80%', color: 'var(--text-secondary)' }}>
          No anomalies detected yet
        </div>
      ) : (
        <div className="alert-list">
          {alerts.map((alert, idx) => (
            <div key={idx} className={`alert-item ${alert.severity === 'HIGH' ? 'severe' : ''}`}>
              <div className="alert-meta">
                <span>{new Date(alert.time).toLocaleTimeString()}</span>
                <span style={{ 
                  color: alert.severity === 'HIGH' ? 'var(--accent-danger)' : 'var(--accent-warning)',
                  fontWeight: 600,
                  fontSize: '0.75rem'
                }}>
                  {alert.severity}
                </span>
              </div>
              <div className="alert-ip">{alert.src_ip}</div>
              <div style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}>{alert.message}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default AlertsFeed;
