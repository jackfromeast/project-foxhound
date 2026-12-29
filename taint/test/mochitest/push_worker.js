// Tells its pages each text of a push message and the source of its marks.

const withSource = (text) => [String(text), text.taint[0]?.flow.at(-1).operation];

onpush = (event) => event.waitUntil((async () => {
  const answer = {text: withSource(event.data.text()), json: withSource(event.data.json().name)};
  for (const client of await clients.matchAll({includeUncontrolled: true})) {
    client.postMessage(answer);
  }
})());
