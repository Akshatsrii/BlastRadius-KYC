import { useId, useState } from 'react';

const CURVES = {
  orange: [
    [2, 29], [16, 26], [30, 19], [46, 17], [62, 13], [78, 5],
  ],
  red: [
    [2, 29], [18, 26], [34, 18], [50, 14], [64, 24], [78, 7],
  ],
  blue: [
    [2, 29], [18, 27], [34, 23], [52, 18], [66, 13], [78, 5],
  ],
  green: [
    [2, 26], [16, 22], [30, 15], [46, 13], [60, 8], [76, 3],
  ],
};

function buildSmoothPath(pts) {
  let d = `M ${pts[0][0]} ${pts[0][1]}`;
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1];
    const [x1, y1] = pts[i];
    const cx = ((x0 + x1) / 2).toFixed(1);
    d += ` C ${cx} ${y0}, ${cx} ${y1}, ${x1} ${y1}`;
  }
  return d;
}

function sampleYAt(pts, targetX) {
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1];
    const [x1, y1] = pts[i];
    if (targetX <= x1 || i === pts.length - 1) {
      const t = Math.max(0, Math.min(1, (targetX - x0) / (x1 - x0 || 1)));
      // smoothstep easing matching cubic curve feel
      const st = t * t * (3 - 2 * t);
      return y0 + (y1 - y0) * st;
    }
  }
  return pts[pts.length - 1][1];
}

/**
 * Interactive animated area sparkline that tracks cursor hover smoothly along its curve.
 */
export default function InteractiveSparkline({
  tone = 'orange',
  stroke = '#f97316',
  fill = '#fed7aa77',
  className = 'spark-svg',
  unitLabel = '',
}) {
  const gradId = useId();
  const [cursorX, setCursorX] = useState(null);
  const pts = CURVES[tone] || CURVES.orange;
  const linePath = buildSmoothPath(pts);
  const areaPath = `${linePath} L ${pts[pts.length - 1][0]} 34 L ${pts[0][0]} 34 Z`;

  const handleMove = (e) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (!rect.width) return;
    const rel = ((e.clientX - rect.left) / rect.width) * 80;
    setCursorX(Math.max(3, Math.min(77, rel)));
  };

  const activeY = cursorX !== null ? sampleYAt(pts, cursorX) : pts[pts.length - 1][1];
  const activeX = cursorX !== null ? cursorX : pts[pts.length - 1][0];
  const pctScore = Math.round(((32 - activeY) / 28) * 100);

  return (
    <div className="spark-interactive-wrap">
      {cursorX !== null && unitLabel && (
        <span className="spark-hover-tip" style={{ color: stroke }}>
          {pctScore}% {unitLabel}
        </span>
      )}
      <svg
        viewBox="0 0 80 34"
        className={`${className} spark-anim-svg`}
        onMouseMove={handleMove}
        onMouseLeave={() => setCursorX(null)}
        role="img"
        aria-label={`${tone} trend sparkline`}
      >
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={stroke} stopOpacity="0.34" />
            <stop offset="100%" stopColor={fill} stopOpacity="0.06" />
          </linearGradient>
        </defs>
        <path d={areaPath} fill={`url(#${gradId})`} className="spark-area-fill" />
        <path
          d={linePath}
          fill="none"
          stroke={stroke}
          strokeWidth="2.2"
          strokeLinecap="round"
          className="spark-line-draw"
        />
        {cursorX !== null && (
          <line
            x1={activeX}
            y1="2"
            x2={activeX}
            y2="34"
            stroke={stroke}
            strokeWidth="1"
            strokeDasharray="2 2"
            opacity="0.65"
          />
        )}
        <circle
          cx={activeX}
          cy={activeY}
          r={cursorX !== null ? '5.5' : '3.8'}
          fill={stroke}
          opacity="0.22"
          className="spark-dot-halo"
        />
        <circle
          cx={activeX}
          cy={activeY}
          r={cursorX !== null ? '3' : '2.1'}
          fill="#ffffff"
          stroke={stroke}
          strokeWidth="1.8"
          className="spark-dot-core"
        />
      </svg>
    </div>
  );
}
