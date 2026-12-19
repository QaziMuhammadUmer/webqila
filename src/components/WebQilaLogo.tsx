import React from 'react';

interface WebQilaLogoProps {
  /** Pixel height/width for the square official logo container. Preserves aspect ratio. */
  size?: number;
  className?: string;
  alt?: string;
}

/** Official WebQila emblem (Q inside fortress shield) rendered at native aspect ratio without distortion. */
export const WebQilaLogo: React.FC<WebQilaLogoProps> = ({
  size = 32,
  className = '',
  alt = 'WebQila Logo',
}) => {
  return (
    <img
      src="/assets/webqila/webqila-logo-mark.png"
      alt={alt}
      width={size}
      height={size}
      className={`object-contain shrink-0 select-none ${className}`}
      style={{ width: size, height: size }}
      draggable={false}
    />
  );
};
