import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import RootBootstrap from './components/RootBootstrap.jsx';

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <RootBootstrap />
  </StrictMode>
);
