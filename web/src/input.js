// One FIFO per PTY and connection. Navigating to another window may dispose
// its renderer, but must not cancel keystrokes the user already submitted.
export function inputQueue(post, report) {
  const channels = new Map();
  async function drain(id, channel) {
    try {
      while (channel.pending.length) {
        const batch = channel.pending;
        channel.pending = [];
        for (const bytes of batch) {
          for (let at = 0; at < bytes.length; at += 16384) {
            await post(id, bytes.subarray(at, at + 16384));
          }
          channel.size -= bytes.length;
        }
      }
    } catch (error) {
      if (error.name !== 'AbortError') report(`Input interrupted: ${error.message} Unconfirmed input was not replayed.`);
    } finally {
      channels.delete(id);
    }
  }
  return (id, bytes) => {
    if (!bytes.length) return;
    let channel = channels.get(id);
    if ((channel?.size || 0) + bytes.length > 4 * 1024 * 1024) {
      report('Input buffer full. This input was not sent.');
      return;
    }
    if (!channel) {
      channel = {pending:[bytes], size:bytes.length};
      channels.set(id, channel);
      channel.drain = drain(id, channel);
    } else {
      channel.pending.push(bytes);
      channel.size += bytes.length;
    }
    return channel.drain;
  };
}
