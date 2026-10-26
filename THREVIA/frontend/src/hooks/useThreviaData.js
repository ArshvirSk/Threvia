import { useState, useEffect, useCallback } from 'react';
import { useFilters, ATTACK_TYPES } from '../context/FiltersContext';

const API_BASE = 'http://localhost:5001';
const padSeconds = (val) => (val && val.length === 16 ? `${val}:00` : val);

export default function useThreviaData() {
  const { filters } = useFilters();
  const [metrics, setMetrics] = useState(null);
  const [timeseries, setTimeseries] = useState(null);
  const [alerts, setAlerts] = useState(null);
  const [incidents, setIncidents] = useState(null);
  const [graphData, setGraphData] = useState(null);
  const [loading, setLoading] = useState(true);

  const buildQuery = useCallback(() => {
    const params = new URLSearchParams();
    if (filters.attackTypes.length > 0 && filters.attackTypes.length < ATTACK_TYPES.length) {
      params.set('attack_type', filters.attackTypes.join(','));
    }
    if (filters.start) params.set('start', padSeconds(filters.start));
    if (filters.end) params.set('end', padSeconds(filters.end));
    params.set('threshold', filters.threshold);
    return params.toString();
  }, [filters]);

  const fetchStreamData = useCallback(async () => {
    try {
      const query = buildQuery();
      const [metricsRes, tsRes, alertsRes, incidentsRes] = await Promise.all([
        fetch(`${API_BASE}/api/metrics?${query}`),
        fetch(`${API_BASE}/api/timeseries?${query}`),
        fetch(`${API_BASE}/api/alerts?${query}`),
        fetch(`${API_BASE}/api/incidents?${query}`)
      ]);
      setMetrics(await metricsRes.json());
      setTimeseries(await tsRes.json());
      setAlerts(await alertsRes.json());
      setIncidents(await incidentsRes.json());
    } catch (err) {
      console.error('Error fetching stream data:', err);
    } finally {
      setLoading(false);
    }
  }, [buildQuery]);

  const fetchGraphData = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/graph`);
      const data = await res.json();
      setGraphData(data);
    } catch (err) {
      console.error('Error fetching graph data:', err);
    }
  }, []);

  // Initial load: fetch telemetry & graph topology
  useEffect(() => {
    fetchStreamData();
    fetchGraphData();
  }, [fetchStreamData, fetchGraphData]);

  // Stream polling: poll real-time metrics/alerts every 5s (graph topology is static)
  useEffect(() => {
    const interval = setInterval(fetchStreamData, 5000);
    return () => clearInterval(interval);
  }, [fetchStreamData]);

  return { metrics, timeseries, alerts, incidents, graphData, loading, refreshGraph: fetchGraphData };
}

