import React from 'react';
import { HashRouter, Routes, Route } from 'react-router-dom';
import './index.css';
import './App.css';
import { FiltersProvider } from './context/FiltersContext';
import Layout from './components/Layout';
import Overview from './pages/Overview';
import Investigate from './pages/Investigate';
import Network from './pages/Network';
import AlertsPage from './pages/Alerts';
import Model from './pages/Model';
import Forecast from './pages/Forecast';
import Benchmarks from './pages/Benchmarks';
import HowItWorks from './pages/HowItWorks';

function App() {
  return (
    <FiltersProvider>
      <HashRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route path="/" element={<Overview />} />
            <Route path="/investigate" element={<Investigate />} />
            <Route path="/network" element={<Network />} />
            <Route path="/alerts" element={<AlertsPage />} />
            <Route path="/model" element={<Model />} />
            <Route path="/forecast" element={<Forecast />} />
            <Route path="/benchmarks" element={<Benchmarks />} />
            <Route path="/how-it-works" element={<HowItWorks />} />
          </Route>
        </Routes>
      </HashRouter>
    </FiltersProvider>
  );
}

export default App;
