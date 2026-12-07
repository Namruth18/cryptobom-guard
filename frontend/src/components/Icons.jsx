import React from "react";
const I = ({ d, ...p }) => <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...p}>{d}</svg>;
export const IconScan = () => <I d={<><circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="4.5" /><path d="M12 12l6-4" /></>} />;
export const IconGauge = () => <I d={<><path d="M4 16a8 8 0 1116 0" /><path d="M12 16l4-5" /><circle cx="12" cy="16" r="1" /></>} />;
export const IconFix = () => <I d={<path d="M14.5 6.5a4 4 0 00-5 5L4 17l3 3 5.5-5.5a4 4 0 005-5l-2.5 2.5-2-2z" />} />;
export const IconBom = () => <I d={<><rect x="5" y="3" width="14" height="18" rx="1.5" /><path d="M9 8h6M9 12h6M9 16h4" /></>} />;
export const IconClock = () => <I d={<><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>} />;
export const Mark = () => (
  <svg width="38" height="38" viewBox="0 0 40 40" aria-hidden="true">
    <circle cx="20" cy="20" r="18" fill="none" stroke="#a8d6c4" strokeWidth="1.2" />
    {[0, 1, 2, 3, 4].map((i) => <ellipse key={i} cx="20" cy="20" rx="14" ry="5.5" fill="none" stroke="#e7eee8" strokeWidth=".9" transform={`rotate(${i * 36} 20 20)`} />)}
    <circle cx="20" cy="20" r="3.2" fill="#e7eee8" />
  </svg>
);
