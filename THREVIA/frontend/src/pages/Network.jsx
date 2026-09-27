import React from 'react';
import useThreviaData from '../hooks/useThreviaData';
import ThreatGraph from '../components/ThreatGraph';

const Network = () => {
  const { graphData } = useThreviaData();
  return (
    <div className="page">
      <header className="page-header">
        <h2>Network</h2>
        <p>Attacker-host communication graph</p>
      </header>
      <div className="network-page-graph">
        <ThreatGraph data={graphData} />
      </div>
    </div>
  );
};

export default Network;
