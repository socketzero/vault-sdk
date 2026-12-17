/** The workerd side of the interop check. See scenario.mjs. */

import { consume, produce } from "./scenario.mjs";

export default {
  async fetch(request) {
    try {
      const path = new URL(request.url).pathname;
      if (path === "/produce") return Response.json(await produce("workerd"));
      if (path === "/consume") return Response.json(await consume(await request.json()));
      return new Response("not found", { status: 404 });
    } catch (error) {
      return Response.json({ error: `${error?.name}: ${error?.message}` }, { status: 500 });
    }
  },
};
