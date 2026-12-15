/**
 * Appel réseau partagé par les deux scripts. L'API ne redirige jamais : une
 * redirection vient du reverse proxy, qui renvoie vers la page de connexion
 * quand la session a expiré. Suivie, elle sort de l'origine et le navigateur
 * ne dit plus que « Failed to fetch ».
 */
export const reachFunction = `async function reach(path,init){
  let response;
  try{response=await fetch(path,{...init,redirect:'manual'})}
  catch{throw new Error('Keso ne répond pas. Vérifiez votre connexion, puis réessayez.')}
  if(response.type==='opaqueredirect')throw new Error('Votre session a expiré. Reconnectez-vous à Keso dans un autre onglet, puis réessayez ici : votre saisie est conservée.');
  return response;
}`;
