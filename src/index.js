export default {
  async fetch() {
    return new Response("COMPLEX Worker online", {
      headers: { "content-type": "text/plain; charset=utf-8" }
    });
  }
};
