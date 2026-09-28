import React from 'react';
import { useSearchParams } from 'react-router-dom';
import IPInvestigator from '../components/IPInvestigator';

const Investigate = () => {
  const [searchParams] = useSearchParams();
  const initialIp = searchParams.get('ip') || '';

  return (
    <div className="page">
      <header className="page-header">
        <h2>Investigate</h2>
        <p>Look up any source IP's Bloom-filter verdict, event history, and batch label</p>
      </header>
      <IPInvestigator initialIp={initialIp} />
    </div>
  );
};

export default Investigate;
