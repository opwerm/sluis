// The drawings of the pages: lines in the colour of the text around them, which the style sheet sizes. Each stands beside words,
// so each is hidden from whoever has the page read out.

const ICONS = {
  menu: <path d="M2 4h12M2 8h12M2 12h12" />,
  people: (
    <>
      <circle cx="6" cy="5.5" r="2.5" />
      <path d="M1.5 13c.5-2.5 2.2-3.8 4.5-3.8s4 1.3 4.5 3.8M10.5 3.2a2.5 2.5 0 010 4.6M12 9.6c1.4.5 2.2 1.7 2.5 3.4" />
    </>
  ),
  alert: (
    <>
      <circle cx="8" cy="8" r="6" />
      <path d="M8 5v3.5M8 11v.2" />
    </>
  ),
  proof: <path d="M8 2l5 2v4c0 3-2.2 5-5 6-2.8-1-5-3-5-6V4zM5.8 8l1.6 1.6 3-3.2" />,
};

export type IconName = keyof typeof ICONS;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 16 16" aria-hidden="true">
      {ICONS[name]}
    </svg>
  );
}

/** The mark of sluis: a lock of a canal from the side, with high water on one side of its gate and low water on the other. */
export function Mark() {
  return (
    <svg className="mark" viewBox="0 0 24 24" aria-hidden="true">
      <path className="water" d="M2.32 9.5H12V22A10 10 0 012.32 9.5zM12 15.5h9.37A10 10 0 0112 22z" />
      <circle cx="12" cy="12" r="10" />
      <path d="M12 2.5v19M2.6 9.5H12M12 15.5h9.1" />
    </svg>
  );
}

/** The same lock from above, for one person: the doors stand shut, or lie open along the walls. */
export function Gate({ open }: { open: boolean }) {
  return (
    <svg className="gate" viewBox="0 0 40 40" aria-hidden="true">
      <path className="water" d={open ? 'M3 20h34A17 17 0 013 20z' : 'M3.75 15H20v22A17 17 0 013.75 15zM20 25h16.25A17 17 0 0120 37z'} />
      <circle cx="20" cy="20" r="17" />
      <path className="door" d={open ? 'M20 3v6M20 31v6' : 'M20 3v34'} />
      <path d={open ? 'M3 20h34' : 'M3.75 15H20M20 25h16.25'} />
    </svg>
  );
}
