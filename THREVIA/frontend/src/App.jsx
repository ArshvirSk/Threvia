import React, { useState, useEffect } from 'react';
import './index.css';
import './App.css';
import MetricsCards from './components/MetricsCards';
import TrafficChart from './components/TrafficChart';
import AttackDistChart from './components/AttackDistChart';
import AlertsFeed from './components/AlertsFeed';
import ThreatGraph from './components/ThreatGraph';

function App() {
  const [metrics, setMetrics] = useState(null);
  const [timeseries, setTimeseries] = useState(null);
  const [alerts, setAlerts] = useState(null);
  const [graphData, setGraphData] = useState(null);
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    try {
      const [metricsRes, tsRes, alertsRes, graphRes] = await Promise.all([
        fetch('http://localhost:5000/api/metrics'),
        fetch('http://localhost:5000/api/timeseries'),
        fetch('http://localhost:5000/api/alerts'),
        fetch('http://localhost:5000/api/graph')
      ]);

      setMetrics(await metricsRes.json());
      setTimeseries(await tsRes.json());
      setAlerts(await alertsRes.json());
      setGraphData(await graphRes.json());
    } catch (error) {
      console.error("Error fetching data:", error);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    // Refresh data every 5 seconds for a "live" feel
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, []);

  if (loading) {
    return (
      <div className="loading-screen">
        <div className="spinner"></div>
        <h2>Initializing THREVIA Platform...</h2>
      </div>
    );
  }

  return (
    <div className="app-container">
      <header className="header">
        <div>
          <h1>THREVIA</h1>
          <p>Big Data Cybersecurity Intelligence Platform</p>
        </div>
      </header>

      <main className="dashboard-grid">
        <MetricsCards metrics={metrics} />
        
        <AttackDistChart data={metrics?.distribution} />
        <TrafficChart data={timeseries} />
        
        <ThreatGraph data={graphData} />
        <AlertsFeed alerts={alerts} />
      </main>
    </div>
  );
}

export default App;
