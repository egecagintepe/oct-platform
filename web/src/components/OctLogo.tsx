export function OctLogo({size=34}:{size?:number}){
return <svg aria-hidden="true" width={size} height={size} viewBox="-20 -20 40 40" fill="currentColor">
{Array.from({length:8},(_,index)=><path key={index} transform={`rotate(${45*index})`} d="M-7 -18H6L-5 -7H-11Z"/>)}
</svg>}
