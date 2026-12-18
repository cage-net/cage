import { createContext, useContext } from 'react'

/** Controls whether form fields inside a Section use a side-by-side row layout. */
export const FieldRowLayoutContext = createContext(false)

export function useFieldRowLayout() {
  return useContext(FieldRowLayoutContext)
}
