/** An event's time on the viewer's clock, like the rest of the app's times. */
export const eventClock = (ms: number, withDate: boolean) =>
  new Date(ms).toLocaleString('en-GB', {
    ...(withDate ? { day: 'numeric', month: 'short' } : {}),
    hour: '2-digit',
    minute: '2-digit',
  });
