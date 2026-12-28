import { jest } from '@jest/globals';
import { detectInjections, stopInjectionMonitoring } from '../index.js';

let notify;
let scripts;
const inject = (src) => {
  const node = { tagName: 'SCRIPT', src };
  scripts.push(node);
  return () => notify([{ addedNodes: [node] }]);
};

describe('detectInjections', () => {
  beforeEach(() => {
    scripts = [{ tagName: 'SCRIPT', src: '/app.js' }];
    globalThis.window = {};
    globalThis.document = { documentElement: {}, querySelectorAll: () => scripts };
    globalThis.MutationObserver = class {
      constructor(callback) {
        notify = callback;
      }
      observe() {}
      disconnect() {}
    };
  });

  afterEach(() => {
    stopInjectionMonitoring();
    delete globalThis.window;
    delete globalThis.document;
    delete globalThis.MutationObserver;
  });

  test('later calls report scripts found since monitoring started', () => {
    const first = detectInjections();
    inject('/evil.js')();
    expect(first.injectedScripts).toEqual(['/evil.js']);
    expect(detectInjections().injectedScripts).toEqual(['/evil.js']);
  });

  test('a call made before the observer fires does not hide a script', () => {
    detectInjections();
    const deliver = inject('/pending.js');
    detectInjections();
    deliver();
    expect(detectInjections().injectedScripts).toEqual(['/pending.js']);
  });

  test('callbacks from later calls are registered, each once', () => {
    const onDetection = jest.fn();
    detectInjections();
    detectInjections([], onDetection);
    detectInjections([], onDetection);
    inject('')();
    expect(onDetection.mock.calls).toEqual([[{ type: 'script_injection', src: 'inline' }]]);
  });

  test('stopping clears results and callbacks', () => {
    const onDetection = jest.fn();
    detectInjections([], onDetection);
    inject('/one.js')();
    stopInjectionMonitoring();
    expect(detectInjections().injectedScripts).toEqual([]);
    inject('/two.js')();
    expect(onDetection).toHaveBeenCalledTimes(1);
  });
});
