import React from 'react';
import implementationSteps from '../data/implementationSteps';

const HowItWorks = () => (
  <div className="page">
    <header className="page-header">
      <h2>How It Works</h2>
      <p>
        High-level pipeline stages mapped across the Big Data syllabus modules. Complete mathematical formulas and benchmark notes are documented in <code>docs/METHODOLOGY.md</code>.
      </p>
    </header>

    <div className="steps-grid">
      {implementationSteps.map((step) => (
        <div key={step.id} className="glass-panel step-card">
          <span className="step-badge">{step.id}</span>
          <h3 className="step-title">{step.title}</h3>
          <span className="step-module-tag">{step.moduleLabel}</span>
          <ul className="step-description-list">
            {step.description.map((point, i) => (
              <li key={i}>{point}</li>
            ))}
          </ul>
        </div>
      ))}
    </div>


  </div>
);

export default HowItWorks;
