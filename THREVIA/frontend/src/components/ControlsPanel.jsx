import React from 'react';
import { SlidersHorizontal, RotateCcw } from 'lucide-react';

const ATTACK_TYPES = ['BENIGN', 'DoS', 'PortScan', 'Botnet'];

const DEFAULT_FILTERS = {
  attackTypes: [...ATTACK_TYPES],
  start: '',
  end: '',
  threshold: 10
};

const ControlsPanel = ({ filters, onChange }) => {
  const toggleType = (type) => {
    const next = filters.attackTypes.includes(type)
      ? filters.attackTypes.filter((t) => t !== type)
      : [...filters.attackTypes, type];
    onChange({ ...filters, attackTypes: next });
  };

  return (
    <div className="glass-panel controls-panel">
      <div className="panel-header">
        <SlidersHorizontal size={22} />
        Filters &amp; Detection Sensitivity
      </div>

      <div className="controls-row">
        <div className="control-group">
          <label>Attack Types</label>
          <div className="chip-row">
            {ATTACK_TYPES.map((type) => (
              <button
                key={type}
                type="button"
                className={`chip ${filters.attackTypes.includes(type) ? 'chip-active' : ''}`}
                onClick={() => toggleType(type)}
              >
                {type}
              </button>
            ))}
          </div>
        </div>

        <div className="control-group">
          <label>Time Range</label>
          <div className="time-range-row">
            <input
              type="datetime-local"
              value={filters.start}
              onChange={(e) => onChange({ ...filters, start: e.target.value })}
            />
            <span>to</span>
            <input
              type="datetime-local"
              value={filters.end}
              onChange={(e) => onChange({ ...filters, end: e.target.value })}
            />
          </div>
        </div>

        <div className="control-group threshold-group">
          <label>
            Spike Sensitivity <span className="threshold-value">(threshold: {filters.threshold})</span>
          </label>
          <input
            type="range"
            min="2"
            max="30"
            step="1"
            value={filters.threshold}
            onChange={(e) => onChange({ ...filters, threshold: Number(e.target.value) })}
          />
        </div>

        <button type="button" className="reset-btn" onClick={() => onChange({ ...DEFAULT_FILTERS })}>
          <RotateCcw size={14} /> Reset
        </button>
      </div>
    </div>
  );
};

export { DEFAULT_FILTERS, ATTACK_TYPES };
export default ControlsPanel;
