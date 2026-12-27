// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

/**
 * Generic tool panel: renders fields and outputs from a descriptor and recomputes on every change.
 *
 * @module     filter_cyberlab/modules/tool-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import Templates from 'core/templates';
import {getStrings} from 'core/str';

const component = 'filter_cyberlab';
let counter = 0;

/** Largest file a file field reads, in bytes. */
const MAX_FILE = 5 * 1024 * 1024;

/**
 * Fill {$a} and {$a->name} in a language string loaded without parameters.
 *
 * @param {string} text
 * @param {*} a scalar or object
 * @returns {string}
 */
export const fmt = (text, a) => text.replace(/\{\$a(?:->(\w+))?\}/g, (m, key) => String(key ? (a || {})[key] : a));

/**
 * The starting value of a field: a language string, a fixed value or empty.
 *
 * @param {Object} field
 * @param {Object} strings loaded language strings
 * @returns {string}
 */
const initialValue = (field, strings) => {
    if (field.valueKey) {
        return strings[field.valueKey].replace(/\\n/g, '\n');
    }
    return field.value === undefined ? '' : String(field.value);
};

/**
 * Mount a tool.
 *
 * A descriptor has:
 * - fields: [{name, label, type: text|number|textarea|select|checkbox|file, value, valueKey, options: [{value, label}], readonly}]
 *   where a file field gives compute() the bytes of the chosen file (Uint8Array, at most 5 MB) or null;
 *   where label, valueKey and option labels are language string keys;
 * - outputs: [{name, label, picture}] (label is a language string key); the value of a picture output is
 *   {width, height, pixels, palette}: pixels are grey values, or indexes into palette ([[r, g, b], ...]) when there is one,
 *   or, with rgba: true, red, green, blue and alpha of each pixel;
 * - keys: further language string keys that compute() uses;
 * - chart: true to show the frequency chart;
 * - compute(values, t): returns {outputs: {name: text}, status: {key, a, ok}, chart: {text: [26], english: [26]}}
 *   and may be async. t(key, a) returns the formatted language string.
 *
 * The returned controller reads and sets the state of the tool (the values of its fields, without the files and the
 * read-only fields), for the reader's own copy, the class view and follow the teacher:
 * - getState(): {name: value}; original: the state the tool started with;
 * - setState(values): puts the values in the fields and computes again;
 * - setReadOnly(on): locks the fields (while the reader follows the teacher);
 * - status(): ok (green status line), bad (red) or '' (none);
 * - describe(values): [{name, label, value, changed}] with the option labels of the selects, for the class view;
 * - onChange(listener): listener(source) after each computation, source 'user' for an edit of the reader and 'set'
 *   for setState.
 *
 * @param {HTMLElement} root the element that receives the panel
 * @param {Object} descriptor
 * @returns {Promise<Object>} the controller
 */
export const mount = async(root, descriptor) => {
    const uid = 'cyberlab-tool-' + (++counter);
    const keys = new Set(descriptor.keys || []);
    descriptor.fields.forEach((f) => {
        keys.add(f.label);
        if (f.valueKey) {
            keys.add(f.valueKey);
        }
        (f.options || []).forEach((o) => keys.add(o.label));
    });
    descriptor.outputs.forEach((o) => keys.add(o.label));
    if (descriptor.outputs.some((o) => !o.picture)) {
        keys.add('copy_output');
        keys.add('copied_output');
    }
    if (descriptor.outputs.some((o) => o.picture)) {
        keys.add('download_png');
    }
    if (descriptor.chart) {
        keys.add('chart_text');
        keys.add('chart_english');
    }
    const list = Array.from(keys);
    const loaded = await getStrings(list.map((key) => ({key, component})));
    const strings = Object.fromEntries(list.map((key, i) => [key, loaded[i]]));
    const t = (key, a) => fmt(strings[key] || key, a);

    const context = {
        uid,
        fields: descriptor.fields.map((f) => ({
            id: `${uid}-${f.name}`,
            region: f.name,
            label: strings[f.label],
            value: initialValue(f, strings),
            checked: f.type === 'checkbox' && f.value === true,
            readonly: !!f.readonly,
            istextarea: f.type === 'textarea',
            isselect: f.type === 'select',
            ischeckbox: f.type === 'checkbox',
            isnumber: f.type === 'number',
            isfile: f.type === 'file',
            istext: f.type === 'text',
            options: (f.options || []).map((o) => ({value: o.value, label: strings[o.label], selected: o.value === f.value})),
        })),
        outputs: descriptor.outputs.map((o) => ({id: `${uid}-${o.name}`, region: o.name, label: strings[o.label],
            ispicture: !!o.picture, istext: !o.picture,
            copylabel: strings.copy_output || '', downloadlabel: strings.download_png || ''})),
        haschart: !!descriptor.chart,
        chartcipher: strings.chart_text || '',
        chartenglish: strings.chart_english || '',
    };
    const {html, js} = await Templates.renderForPromise('filter_cyberlab/tool', context);
    Templates.replaceNodeContents(root, html, js);

    const region = (name) => root.querySelector(`[data-region="${name}"]`);
    const files = {};
    const readValues = () => Object.fromEntries(descriptor.fields.map((f) => {
        const el = region(f.name);
        if (f.type === 'file') {
            return [f.name, files[f.name] || null];
        }
        return [f.name, f.type === 'checkbox' ? el.checked : el.value];
    }));

    let run = 0;
    let statusKey = '';
    const listeners = [];
    const update = async(source = 'user') => {
        const mine = ++run;
        let result;
        try {
            result = await descriptor.compute(readValues(), t);
        } catch (e) {
            result = {outputs: {}, status: {key: 'err_numbers', ok: false}};
        }
        if (mine !== run) {
            return;
        }
        descriptor.outputs.forEach((o) => {
            const value = result.outputs && result.outputs[o.name];
            if (o.picture) {
                drawPicture(region(o.name), value);
            } else {
                region(o.name).textContent = value || '';
            }
        });
        const status = region('status');
        status.textContent = result.status ? t(result.status.key, result.status.a) : '';
        status.classList.toggle('cyberlab-ok', !!(result.status && result.status.ok));
        status.classList.toggle('cyberlab-bad', !!(result.status && !result.status.ok));
        statusKey = statusOf(result);
        if (descriptor.chart && result.chart) {
            drawChart(region('chart'), result.chart);
        }
        listeners.forEach((listener) => listener(source));
    };
    descriptor.fields.forEach((f) => {
        if (f.type === 'file') {
            region(f.name).addEventListener('change', async(e) => {
                const file = e.target.files[0];
                files[f.name] = file && file.size <= MAX_FILE ? new Uint8Array(await file.arrayBuffer()) : null;
                update();
            });
            return;
        }
        region(f.name).addEventListener(f.type === 'select' || f.type === 'checkbox' ? 'change' : 'input', () => update());
    });
    root.querySelectorAll('[data-action="copy"]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const target = region(btn.dataset.target);
            const text = target ? target.textContent || '' : '';
            if (!text || !navigator.clipboard) {
                return;
            }
            navigator.clipboard.writeText(text).then(() => {
                btn.textContent = strings.copied_output || 'Copied';
                window.setTimeout(() => {
                    btn.textContent = strings.copy_output || 'Copy';
                }, 1500);
                return null;
            }).catch(() => null);
        });
    });
    root.querySelectorAll('[data-action="download"]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const canvas = region(btn.dataset.target);
            if (!canvas || typeof canvas.toDataURL !== 'function') {
                return;
            }
            const link = document.createElement('a');
            link.download = `cyberlab-${btn.dataset.target}.png`;
            link.href = canvas.toDataURL('image/png');
            link.click();
        });
    });
    await update('set');

    const kept = descriptor.fields.filter((f) => f.type !== 'file' && !f.readonly);
    const getState = () => Object.fromEntries(kept.map((f) => {
        const el = region(f.name);
        return [f.name, f.type === 'checkbox' ? el.checked : el.value];
    }));
    const original = getState();
    return {
        original,
        getState,
        setState: async(values) => {
            kept.forEach((f) => {
                if (!values || !Object.prototype.hasOwnProperty.call(values, f.name)) {
                    return;
                }
                const el = region(f.name);
                if (f.type === 'checkbox') {
                    el.checked = values[f.name] === true;
                } else if (typeof values[f.name] === 'string') {
                    el.value = values[f.name];
                }
            });
            await update('set');
        },
        setReadOnly: (on) => {
            descriptor.fields.forEach((f) => {
                const el = region(f.name);
                if (f.type === 'select' || f.type === 'checkbox' || f.type === 'file') {
                    el.disabled = on;
                } else if (!f.readonly) {
                    el.readOnly = on;
                }
            });
        },
        status: () => statusKey,
        describe: (values) => kept.filter((f) => values && Object.prototype.hasOwnProperty.call(values, f.name)).map((f) => {
            const value = values[f.name];
            let text = String(value);
            if (f.type === 'checkbox') {
                text = value === true ? '✓' : '✗';
            } else if (f.type === 'select') {
                const option = (f.options || []).find((o) => o.value === value);
                text = option ? strings[option.label] : text;
            }
            return {name: f.name, label: strings[f.label], value: text, changed: value !== original[f.name]};
        }),
        onChange: (listener) => listeners.push(listener),
    };
};

/**
 * The status of a computation for the class view: ok when the status line is green, bad when it is red, '' for none.
 *
 * @param {{status: ?{ok: boolean}}} result
 * @returns {string}
 */
export const statusOf = (result) => {
    if (!result || !result.status) {
        return '';
    }
    return result.status.ok ? 'ok' : 'bad';
};

/**
 * Draw two series of 26 letter frequencies as bars.
 *
 * @param {HTMLElement} el
 * @param {{text: number[], english: number[]}} chart percentages
 */
const drawChart = (el, chart) => {
    el.replaceChildren();
    const max = Math.max(...chart.text, ...chart.english, 1);
    for (let i = 0; i < 26; i++) {
        const col = document.createElement('div');
        col.className = 'cyberlab-chart-col';
        [['text', chart.text[i]], ['english', chart.english[i]]].forEach(([kind, value]) => {
            const bar = document.createElement('span');
            bar.className = 'cyberlab-bar cyberlab-bar-' + kind;
            bar.style.height = ((value / max) * 100).toFixed(1) + '%';
            col.appendChild(bar);
        });
        const label = document.createElement('span');
        label.className = 'cyberlab-chart-label';
        label.textContent = String.fromCharCode(65 + i);
        col.appendChild(label);
        el.appendChild(col);
    }
};

/**
 * Draw a picture output on its canvas.
 *
 * @param {HTMLCanvasElement} canvas
 * @param {{width: number, height: number, pixels: ArrayLike<number>, palette: (number[][]|undefined)}|undefined} picture
 */
const drawPicture = (canvas, picture) => {
    if (!picture) {
        canvas.width = 1;
        canvas.height = 1;
        canvas.getContext('2d').clearRect(0, 0, 1, 1);
        return;
    }
    canvas.width = picture.width;
    canvas.height = picture.height;
    const context = canvas.getContext('2d');
    const image = context.createImageData(picture.width, picture.height);
    if (picture.rgba) {
        image.data.set(picture.pixels);
        context.putImageData(image, 0, 0);
        return;
    }
    for (let i = 0; i < picture.pixels.length; i++) {
        const grey = picture.pixels[i];
        const [r, g, b] = picture.palette ? picture.palette[grey] : [grey, grey, grey];
        image.data.set([r, g, b, 255], 4 * i);
    }
    context.putImageData(image, 0, 0);
};
