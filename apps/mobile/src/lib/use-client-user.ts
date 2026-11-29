import { useQueryClient } from '@tanstack/react-query';

/**
 * True for a client user, read from the session query the shell loads before
 * any screen renders. The API refuses client users every closed feature; this
 * only keeps the app from asking for one.
 */
export function useIsClientUser(): boolean {
  return useQueryClient().getQueryData<{ role?: string }>(['me'])?.role === 'CLIENT_USER';
}
