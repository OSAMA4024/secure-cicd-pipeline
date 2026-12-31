import { z } from "zod";

export const dashboardSearchSchema = z.object({
  q: z.string().optional(),
  severity: z.string().optional(),
  scanner: z.string().optional(),
  status: z.string().optional(),
  sort: z.string().optional(),
  riskCategory: z.string().optional(),
  page: z.coerce.number().int().catch(1).optional(),
  ecosystem: z.string().optional(),
  dependency: z.string().optional(),
  vulnerability: z.string().optional(),
  base: z.string().optional(),
  target: z.string().optional(),
});
