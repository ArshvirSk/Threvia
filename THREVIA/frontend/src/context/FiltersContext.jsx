import React, { createContext, useContext, useState } from 'react';

// Keep in sync with risk/config.py ATTACK_TYPES (all classes produced by
// convert_cicids.py), so the filter never hides a class the pipeline scores.
export const ATTACK_TYPES = [
  'BENIGN', 'DoS', 'DDoS', 'PortScan', 'BruteForce', 'WebAttack', 'Botnet', 'Infiltration',
];
export const DEFAULT_FILTERS = {
  attackTypes: [...ATTACK_TYPES],
  start: '',
  end: '',
  threshold: 10
};

const FiltersContext = createContext(null);

export const FiltersProvider = ({ children }) => {
  const [filters, setFilters] = useState({ ...DEFAULT_FILTERS });
  return (
    <FiltersContext.Provider value={{ filters, setFilters }}>
      {children}
    </FiltersContext.Provider>
  );
};

export const useFilters = () => {
  const ctx = useContext(FiltersContext);
  if (!ctx) throw new Error('useFilters must be used within FiltersProvider');
  return ctx;
}
