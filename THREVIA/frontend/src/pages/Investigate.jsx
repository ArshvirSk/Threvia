import React from 'react';
import IPInvestigator from '../components/IPInvestigator';

const Investigate = () => (
  <div className="page">
    <header className="page-header">
      <h2>Investigate</h2>
      <p>Look up any source IP's Bloom-filter verdict, event history, and batch label</p>
    </header>
    <IPInvestigator />
  </div>
);

export default Investigate;
