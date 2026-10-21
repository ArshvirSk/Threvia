import React from 'react';
import { useFilters } from '../context/FiltersContext';
import useThreviaData from '../hooks/useThreviaData';
import ControlsPanel from '../components/ControlsPanel';
import MetricsCards from '../components/MetricsCards';
import AttackDistChart from '../components/AttackDistChart';
import TrafficChart from '../components/TrafficChart';
import RiskRadar from '../components/RiskRadar';
import RiskMetricsCard from '../components/RiskMetricsCard';
import RiskCalibrationCard from '../components/RiskCalibrationCard';

const Overview = () => {
  const { filters, setFilters } = useFilters();
  const { metrics, timeseries, loading } = useThreviaData();

  if (loading) {
    return (
      <div className="loading-screen">
        <div className="spinner"></div>
        <h2>Initializing THREVIA Platform...</h2>
      </div>
    );
  }

  return (
    <div className="page">
      <header className="page-header">
        <h2>Overview</h2>
        <p>Real-time traffic and attack summary</p>
      </header>

      <ControlsPanel filters={filters} onChange={setFilters} />
      <MetricsCards metrics={metrics} />

      <div className="dashboard-grid">
        <RiskRadar />
        <RiskMetricsCard />
      </div>

      <div className="dashboard-grid">
        <RiskCalibrationCard />
      </div>

      <div className="dashboard-grid">
        <AttackDistChart data={metrics?.distribution} />
        <TrafficChart data={timeseries} />
      </div>
    </div>
  );
};

export default Overview;
