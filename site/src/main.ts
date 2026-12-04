import "./styles/main.css";
import { initCommon } from "./common";
import { initFlow } from "./flow";
import { initHero } from "./hero";

initCommon();
const hero = document.querySelector<HTMLCanvasElement>("[data-hero]");
if (hero) initHero(hero);
const split = document.querySelector<HTMLElement>("[data-split]");
if (split) initFlow(split);
