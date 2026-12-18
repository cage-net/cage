import { useEffect, useRef, useState } from 'react'

/** Slightly shorter than the 1-second sampling interval so each transition finishes before the next sample arrives. */
const DURATION = 700

const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches

/** Tweens smoothly from the currently displayed value to the new value, formatting on each animation frame. */
export function TweenedNumber({ value, format, initialValue = value }: { value: number; format: (value: number) => string; initialValue?: number }) {
  const [shown, setShown] = useState(initialValue)
  const current = useRef(initialValue)

  useEffect(() => {
    const from = current.current
    if (from === value || reducedMotion()) {
      current.current = value
      setShown(value)
      return
    }
    const start = performance.now()
    let frame = requestAnimationFrame(function step(now) {
      const progress = Math.min(1, (now - start) / DURATION)
      current.current = from + (value - from) * (1 - (1 - progress) ** 3)
      setShown(current.current)
      if (progress < 1) frame = requestAnimationFrame(step)
    })
    return () => cancelAnimationFrame(frame)
  }, [value])

  return <>{format(shown)}</>
}
