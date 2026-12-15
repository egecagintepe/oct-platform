# Motion guidelines

The main region is keyed by destination. Its entrance moves 7px up to rest with opacity over 340ms using --enter and --ease. Dialogs and transient feedback use the same entrance. Keep the header and rail stationary. A query refresh must preserve the reading position.

Use --transition-fast for 150ms hover, shadow and press feedback. Press scales to 0.97. Focus rings appear immediately. Do not stagger rows, animate layout dimensions, animate blur, or loop the engraved illustration. Leave loading progress to the native progress element. Never delay a request for an animation.

With prefers-reduced-motion set to reduce, global.css disables CSS animations and transitions including pseudo-elements. New effects must retain their final state with motion disabled. Test Tab, Enter, Escape, opening and closing a menu, and a destination change under both preferences. Confirm no invisible controls remain.

## Direct manipulation

Use --settle (520ms) for the radial stroke and iris rotation. Use --spring (420ms) for the spacing selector and focus lift. Preview changes immediately on focus. Activation pins the selected category. Keep actual counts stable. All movement stops under reduced motion. The browser test checks iris transforms after re-enabling motion.
