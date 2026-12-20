import { createRoute } from '@tanstack/react-router';
import { envRoute } from './route';
import { BaselinesPage } from '$/features/baselines/BaselinesPage';
import { baselinesSearchSchema } from '$/features/baselines/search';

export const envBaselinesRoute = createRoute({
  getParentRoute: () => envRoute,
  path: 'baselines',
  validateSearch: baselinesSearchSchema,
  component: BaselinesPage,
});
