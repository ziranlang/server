/* Browsers cannot open listening sockets. */
export function prepare() {
  return {
    call() {
      return '{"state":"error","error":"unavailable"}';
    }
  };
}
