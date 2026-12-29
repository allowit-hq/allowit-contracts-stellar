export function h(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs))
        node.setAttribute(name, value);
    for (const child of children)
        if (child !== null && child !== undefined)
            node.append(child);
    return node;
}
export function emit(target, type, detail) {
    target.dispatchEvent(new CustomEvent(type, { detail, bubbles: true, composed: true }));
}
export function shortAddress(address) {
    return address.length > 12 ? `${address.slice(0, 4)}…${address.slice(-4)}` : address;
}
/** Local date and time, and the time left until `seconds` (Unix time). */
export function expiry(seconds, now = Date.now()) {
    const left = Math.max(0, Math.floor(seconds - now / 1000));
    const parts = left >= 3600 ? `${Math.floor(left / 3600)} h ${Math.floor(left % 3600 / 60)} min` : left >= 60 ? `${Math.floor(left / 60)} min` : `${left} s`;
    return `${new Date(seconds * 1000).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })} (${left > 0 ? `${parts} left` : 'expired'})`;
}
/**
 * `work`, or the failure `late()` where the time `seconds` (Unix time) comes first: a wallet's prompt can stay open past
 * the time of its step. What `work` gives after that is reported nowhere.
 */
export function inTime(work, seconds, late) {
    let timer;
    const end = new Promise((_, reject) => {
        const wait = () => {
            const left = seconds * 1000 - Date.now();
            if (left <= 0)
                reject(late());
            // A timer holds at most 2^31-1 ms.
            else
                timer = setTimeout(wait, Math.min(left, 2_147_483_647));
        };
        wait();
    });
    return Promise.race([work, end]).finally(() => clearTimeout(timer));
}
/** Shows in `node` the time left until `seconds`, each second while `shown()` holds. */
export function countDown(node, seconds, shown) {
    node.textContent = expiry(seconds);
    const tick = setInterval(() => {
        if (shown())
            node.textContent = expiry(seconds);
        if (!shown() || seconds * 1000 <= Date.now())
            clearInterval(tick);
    }, 1_000);
    // Outside a browser a timer is an object that would hold its process.
    tick.unref?.();
}
/** A base class whose subclasses render from `data`. Created only inside `defineElements`. */
export function base() {
    return class extends HTMLElement {
        #data;
        get data() { return this.#data; }
        set data(value) { this.#data = value; if (this.isConnected)
            this.render(); }
        connectedCallback() { this.render(); }
        render() { }
    };
}
